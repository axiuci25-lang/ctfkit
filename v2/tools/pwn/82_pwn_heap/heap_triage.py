#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""heap_triage.py — Pwn 堆题静态分诊（beta3）。

对 ELF 做静态分析（仅标准库，不执行目标）：
  * 复用 scripts/pwn/elf_checksec.py 解析保护（PIE/NX/Canary/RELRO/Fortify）
  * 提取动态符号：malloc/free/calloc/realloc 等堆 API、read/puts/show 等 I/O API
  * 扫描可读串推断菜单操作（add/edit/free/show/exit），给出堆利用候选技术评分：
    tcache_poison / fastbin_dup / unsorted_leak / uaf / house_of_force / fsop
  * 解析 --libc 的 glibc 版本，或从 ELF 的 GLIBC_2.xx 版本需求推断最低版本，
    推导 safe-linking、tcache key、hooks 是否可用与适用 bins
"""
from __future__ import annotations

import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from heap_common import features_for_version, find_flags, parse_version, version_from_libc_bytes  # noqa: E402

# 复用 1.x elf_checksec（已随 core/pwn 包分发）
for cand in (
    os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", "scripts", "pwn")),
    os.path.abspath(os.path.join(HERE, "..", "..", "..", "scripts", "pwn")),
):
    if os.path.isdir(cand) and cand not in sys.path:
        sys.path.insert(0, cand)
try:
    from elf_checksec import Elf, analyze as elf_analyze  # type: ignore
except Exception as e:  # pragma: no cover
    print("无法导入 scripts/pwn/elf_checksec.py：%s" % e)
    sys.exit(2)

HEAP_FUNCS = {"malloc", "free", "calloc", "realloc", "reallocarray", "memalign", "aligned_alloc", "valloc", "pvalloc", "malloc_usable_size"}
IO_FUNCS = {"read", "fread", "recv", "recvfrom", "gets", "fgets", "scanf", "__isoc99_scanf", "__isoc99_sscanf", "sscanf"}
OUT_FUNCS = {"write", "puts", "printf", "fprintf", "fwrite", "send", "sendto", "__printf_chk", "putchar", "show"}
DANGER_FUNCS = {"system", "execve", "popen", "strcpy", "strcat", "sprintf", "vsprintf", "gets", "memcpy", "strncpy", "read"}

OP_RULES = {
    "add": re.compile(r"(?i)(?:^|[\s\[\]().:_-])(add|alloc|create|new|malloc|insert|allocate|append)(?:$|[\s\[\]().:_-])|新增|添加|申请|分配"),
    "edit": re.compile(r"(?i)(?:^|[\s\[\]().:_-])(edit|update|modify|change|write|set)(?:$|[\s\[\]().:_-])|编辑|修改|改写"),
    "free": re.compile(r"(?i)(?:^|[\s\[\]().:_-])(delete|del|free|remove|release)(?:$|[\s\[\]().:_-])|删除|释放"),
    "show": re.compile(r"(?i)(?:^|[\s\[\]().:_-])(show|view|display|print|list|dump|read)(?:$|[\s\[\]().:_-])|查看|显示|列表|输出"),
    "exit": re.compile(r"(?i)(?:^|[\s\[\]().:_-])(exit|quit|leave|bye)(?:$|[\s\[\]().:_-])|退出|离开"),
}
OP_LABELS = {"add": "新增", "edit": "编辑", "free": "释放", "show": "查看/输出", "exit": "退出"}
TECH_LABELS = {
    "tcache_poison": "tcache poisoning（释放后写 fd 污染 tcache）",
    "fastbin_dup": "fastbin dup / dup2（双重释放 fastbin）",
    "unsorted_leak": "unsorted bin 泄露 libc（main_arena）",
    "uaf": "UAF 重叠 chunk（use-after-free）",
    "house_of_force": "House of Force（覆盖 top chunk size）",
    "fsop": "FSOP / stdout（glibc ≥2.34 无 hook 路线）",
    "largebin_attack": "large bin attack（写任意地址）",
    "house_of_spirit": "House of Spirit（伪造 chunk 释放）",
}


def _strings(raw, min_len=4, limit=6000):
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, raw):
        s = m.group(0).decode("ascii", "replace")
        if len(s) > 160:
            s = s[:160]
        out.append((m.start(), s))
        if len(out) >= limit:
            break
    return out


def _detect_ops(strings, syms):
    ops = {k: [] for k in OP_RULES}
    # 过滤明显系统/库噪声串
    noise = ("GNU C Library", "glibc", "assertion", "FATAL ERROR", "stack smashing", "malloc():", "free():", "Usage:", "usage:")
    for off, s in strings:
        if any(n in s for n in noise):
            continue
        for op, rx in OP_RULES.items():
            if rx.search(s):
                if len(ops[op]) < 6 and not any(x["text"] == s for x in ops[op]):
                    ops[op].append({"text": s, "offset": off})
    # 符号补充：函数名如 add_note/free_note 作为弱证据
    joined = " ".join(syms).lower()
    for op, pats in {
        "add": ("add", "create", "new"), "edit": ("edit", "update", "modify"),
        "free": ("free", "delete", "del"), "show": ("show", "view", "display", "print"),
    }.items():
        if not ops[op]:
            for p in pats:
                if re.search(r"(?:^|_)%s(?:_|$|\d)" % p, joined):
                    ops[op].append({"text": "符号线索：%s*" % p, "offset": -1})
                    break
    return ops


def _infer_min_glibc(raw):
    best = None
    for m in re.finditer(rb"GLIBC_2\.(\d+)", raw):
        v = int(m.group(1))
        if best is None or v > best:
            best = v
    return best


def analyze_file(path, libc_path=""):
    raw = open(path, "rb").read()
    try:
        elf = Elf(raw)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    info = elf_analyze(raw)
    names, sym_src = elf.dynsym_names()
    # 去重并去掉版本后缀（如 puts@GLIBC_2.2.5 不会出现在 dynsym，但保护一下）
    syms = []
    for n in names:
        n = n.split("@", 1)[0]
        if n not in syms:
            syms.append(n)

    heap_imports = sorted(set(s for s in syms if s in HEAP_FUNCS))
    io_imports = sorted(set(s for s in syms if s in IO_FUNCS))
    out_imports = sorted(set(s for s in syms if s in OUT_FUNCS))
    danger_imports = sorted(set(s for s in syms if s in DANGER_FUNCS))
    # 符号表被 strip 时按原始字节兜底探测（弱证据）
    symbol_source = sym_src
    if not syms:
        for f in sorted(HEAP_FUNCS | OUT_FUNCS):
            if f.encode() + b"\x00" in raw:
                if f in HEAP_FUNCS and f not in heap_imports:
                    heap_imports.append(f)
                if f in OUT_FUNCS and f not in out_imports:
                    out_imports.append(f)
        if any(x in raw for x in (b"add", b"edit", b"delete", b"show")):
            symbol_source = "raw_strings_fallback"

    strings = _strings(raw)
    ops = _detect_ops(strings, syms)
    op_summary = [k for k in ("add", "edit", "free", "show", "exit") if ops[k]]
    flags = find_flags(raw)

    # libc 版本：优先 --libc 文件，其次 ELF 的 GLIBC_2.xx 下限
    libc_data = b""
    libc_ver, libc_source = "", ""
    libc_file_used = ""
    if libc_path and os.path.isfile(libc_path):
        try:
            libc_data = open(libc_path, "rb").read(32 * 1024 * 1024)
            libc_ver, libc_source = version_from_libc_bytes(libc_data)
            libc_file_used = libc_path
        except OSError:
            pass
    if not libc_ver:
        minv = _infer_min_glibc(raw)
        if minv is not None:
            libc_ver, libc_source = "2.%d(min)" % minv, "elf_glibc_version_req_min"
    feats = features_for_version(libc_ver, "auto")

    has_add = bool(ops["add"]) or any(x in heap_imports for x in ("malloc", "calloc", "realloc"))
    has_edit = bool(ops["edit"])
    has_free = bool(ops["free"]) or "free" in heap_imports
    has_show = bool(ops["show"]) or any(x in out_imports for x in ("puts", "printf", "write", "__printf_chk", "send"))
    has_menu = len([x for x in op_summary if x != "exit"]) >= 3
    heap_api = bool(heap_imports)

    candidates = []

    def add_cand(tech, score, rationale, prerequisites):
        if score <= 0:
            return
        candidates.append({
            "technique": tech, "label": TECH_LABELS.get(tech, tech),
            "score": round(min(0.99, max(0.05, score)), 2),
            "rationale": rationale, "prerequisites": prerequisites,
        })

    # 有堆 API 才认真给堆技术；仅有菜单字符串时给较低分
    if heap_api or has_menu:
        if has_add and has_free and has_edit:
            r = "存在 malloc/free 与可写已释放 chunk 的编辑操作：典型 tcache poisoning / UAF 写 fd 场景"
            if feats["safe_linking"]:
                r += "；glibc ≥2.32 需先泄露 heap 地址并按 target ^ (chunk_addr>>12) 编码 fd"
            add_cand("tcache_poison", 0.88 if heap_api and has_menu else 0.72, r,
                     ["tcache 未满（同 size free ≤7）", "可编辑已释放 chunk 内容（UAF/越界写）", "可选：泄露 heap 基址（safe-linking 时必需）"])
        if has_free and (has_edit or has_show):
            add_cand("uaf", 0.82 if has_menu else 0.68,
                     "free 之后仍可 edit/show：释放后未清空指针或存在悬空引用，可读写已释放 chunk",
                     ["free 后对象指针未置空且可再次访问", "同 size 重新 malloc 可重叠"])
        if has_add and has_free and (has_edit or has_menu):
            score = 0.78 if has_menu else 0.55
            r = "存在菜单式 alloc/free，可尝试双重释放后 fastbin dup；glibc ≥2.26 默认先走 tcache，需要填满 tcache 或绕过 key 检查"
            if feats["glibc_ge_226"] is False:
                r = "glibc < 2.26 无 tcache，双 free 可直接构造 fastbin dup"
                score += 0.08
            elif feats["tcache"] and feats["tcache_key"]:
                r += "；glibc ≥2.29 还需清 tcache key 或改 key 字段"
            add_cand("fastbin_dup", score, r,
                     ["可触发 double free 或 UAF 写 fastbin fd", "tcache 已满或不可用", "目标 chunk ≤0x80（64-bit）"])
        if has_add and has_free and has_show:
            add_cand("unsorted_leak", 0.76 if has_menu else 0.58,
                     "存在 show 与 free：释放超过 tcache 上限的 chunk 进 unsorted bin，fd/bk 指向 main_arena，可泄露 libc 基址",
                     ["可分配 >0x410 的 chunk（绕过 tcache）", "free 后仍能 show 读 fd/bk", "需避免同 size 立即合并/重分配"])
        if has_edit and has_show and has_add and has_free:
            add_cand("largebin_attack", 0.46,
                     "编辑+查看+分配/释放齐全，可尝试 large bin / unsorted bin 链攻击写 global_max_fast 或目标指针（需大 chunk 与较新 glibc）",
                     ["能分配/释放 large bin 尺寸 chunk", "需要泄露 libc 与 heap 地址", "glibc 版本/校验需实测"])
            add_cand("house_of_force", 0.38,
                     "若编辑操作可越界覆盖 top chunk size（且无 size 校验），可尝试 House of Force 分配任意地址",
                     ["可溢出/UAF 写 top chunk 的 size 字段", "glibc <2.29 更稳（新版本有 top chunk size 检查）", "需要知道目标地址与 top chunk 地址"])
        if feats["hooks_available"] is False and (has_add and has_free and (has_edit or has_show)):
            add_cand("fsop", 0.62,
                     "glibc ≥2.34 已移除 __free_hook/__malloc_hook：需走 stdout 泄露与 FSOP（_IO_wfile_jumps / exit handlers / TLS dtor）",
                     ["能控制 libc 地址的写目标（tcache poisoning/任意写）", "需要 libc 基址与 heap 地址", "熟悉 _IO_FILE 结构与 wide vtable 校验"])
    # 无足够操作证据但导入 malloc/free：给保守候选，便于用户看到下一步
    if not candidates and heap_api:
        candidates.append({"technique": "uaf", "label": TECH_LABELS["uaf"], "score": 0.35,
                           "rationale": "检测到 malloc/free 导入但未识别到明确菜单操作：可能存在堆漏洞，需人工查看反编译/交互逻辑",
                           "prerequisites": ["确认用户输入与 chunk 生命周期", "确认是否存在 UAF / 越界写 / double free"]})
        candidates.append({"technique": "tcache_poison", "label": TECH_LABELS["tcache_poison"], "score": 0.3,
                           "rationale": "默认现代 glibc 路线：若存在 UAF 写 fd 可污染 tcache",
                           "prerequisites": ["确认可编辑已释放 chunk 的 fd"]})

    candidates.sort(key=lambda c: (-c["score"], c["technique"]))
    primitive = candidates[0]["technique"] if candidates else ""
    bins = []
    if feats["tcache"] is not False:
        bins.append("tcache")
    bins += ["fastbin", "unsorted_bin"]
    if has_add and has_free:
        bins += ["small_bin", "large_bin"]
    notes = list(feats["notes"])
    if not heap_api:
        notes.append("动态符号中未发现 malloc/free/calloc/realloc（可能静态链接 / 符号被 strip / 非堆题）。")
    if has_free and not has_show:
        notes.append("未识别 show/输出函数：若有泄露需求，可能需要先确认程序输出接口（如 printf/puts 直接调用）。")
    if feats["safe_linking"] is True and "show" not in op_summary and not has_show:
        notes.append("启用了 safe-linking 且缺少 show 泄露：tcache poisoning 需要能先获得 heap 地址（注意 stdout/溢出）")
    summary_bits = []
    if has_menu:
        summary_bits.append("菜单操作：" + "/".join("%s(%s)" % (k, OP_LABELS[k]) for k in op_summary))
    if heap_imports:
        summary_bits.append("堆导入：" + ", ".join(heap_imports))
    if primitive:
        summary_bits.append("首选路线：%s" % primitive)
    summary = "；".join(summary_bits) or "未识别到明显堆特征"

    return {
        "ok": True,
        "file": path,
        "arch": info["arch"], "bits": info["bits"], "type": info["type"],
        "protections": {
            "relro": info["relro"], "nx": info["nx"], "canary": info["canary"],
            "pie": info["pie"], "fortify": info["fortify"],
        },
        "symbols_source": symbol_source,
        "heap_imports": heap_imports,
        "io_imports": io_imports,
        "out_imports": out_imports,
        "danger_imports": danger_imports,
        "ops": ops,
        "op_summary": op_summary,
        "heap_menu": has_menu,
        "heap_api": heap_api,
        "primitive": primitive,
        "primitive_label": TECH_LABELS.get(primitive, ""),
        "candidates": candidates,
        "recommended_techniques": [c["technique"] for c in candidates],
        "libc": {
            "version": libc_ver or "unknown",
            "source": libc_source or "not_found",
            "file": libc_file_used,
            "features": feats,
        },
        "bins": bins,
        "flags": flags,
        "notes": notes,
        "summary": summary,
        "hint": "下一步：按推荐 technique 运行 pwn_heap_planner 生成步骤，再用 pwn_heap_template 生成 scripts/exp.py；有 libc.so 时传 libc 路径可精确判断 safe-linking/hook",
    }


def main():
    ap = argparse.ArgumentParser(description="Pwn 堆题静态分诊（ELF 堆导入/菜单操作/候选利用技术/glibc 特征）")
    ap.add_argument("--file", required=True, help="ELF 文件路径")
    ap.add_argument("--libc", default="", help="可选：对应 libc.so.6 路径（判断 glibc 版本/ safe-linking / hooks）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not os.path.isfile(a.file):
        msg = "文件不存在：%s" % a.file
        print(__import__("json").dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        res = analyze_file(a.file, a.libc)
    except OSError as e:
        msg = "读不到文件：%s" % e
        print(__import__("json").dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    if not res.get("ok"):
        msg = res.get("error", "解析失败")
        print(__import__("json").dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    if a.json:
        print(__import__("json").dumps(res, ensure_ascii=False, indent=1))
        return 0
    p = res["protections"]
    log = [
        "[HeapTriage] %s（%s %d-bit，%s）" % (a.file, res["arch"], res["bits"], res["type"]),
        "  保护：PIE=%s Canary=%s NX=%s RELRO=%s Fortify=%s" % (p["pie"], p["canary"], p["nx"], p["relro"], p["fortify"]),
        "  堆导入：%s" % (", ".join(res["heap_imports"]) or "(无)"),
        "  输出/IO：%s" % (", ".join(res["out_imports"] + res["io_imports"]) or "(无)"),
    ]
    if res["op_summary"]:
        log.append("  菜单操作：")
        for k in res["op_summary"]:
            samples = "; ".join('"%s"' % x["text"][:60] for x in res["ops"][k][:3])
            log.append("    %-5s %s" % (k, samples))
    log.append("  glibc：%s（来源 %s）safe-linking=%s tcache_key=%s hooks=%s" % (
        res["libc"]["version"], res["libc"]["source"],
        res["libc"]["features"]["safe_linking"], res["libc"]["features"]["tcache_key"],
        res["libc"]["features"]["hooks_available"]))
    log.append("  候选技术：")
    for c in res["candidates"]:
        log.append("    [%.2f] %-16s %s" % (c["score"], c["technique"], c["rationale"]))
    for n in res["notes"]:
        log.append("  提示：" + n)
    if res["flags"]:
        log.append("  FLAGS: " + ", ".join(res["flags"]))
    print("\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())
