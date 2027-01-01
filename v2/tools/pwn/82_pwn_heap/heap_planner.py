#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""heap_planner.py — Pwn 堆利用路线规划（beta3）。

输入：--technique（auto/tcache_poison/fastbin_dup/unsorted_leak/uaf/house_of_force/fsop/largebin_attack）
     --libc-version / --safe-linking / --ops（逗号分隔 add,edit,free,show）/ --target / --arch
输出：分步利用步骤、前置条件、坑点、目标地址建议（hooks 可用时 __free_hook，否则 stdout/exit_funcs）
只生成规划文本，不连接、不执行目标。
"""
from __future__ import annotations

import argparse
import json
import sys

from heap_common import features_for_version, parse_version

TECH_LABELS = {
    "tcache_poison": "tcache poisoning",
    "fastbin_dup": "fastbin dup / dup2",
    "unsorted_leak": "unsorted bin 泄露 libc",
    "uaf": "UAF 重叠 chunk",
    "house_of_force": "House of Force",
    "fsop": "FSOP / stdout",
    "largebin_attack": "large bin attack",
}
SUPPORTED = list(TECH_LABELS.keys())


def _auto_technique(ops, feats, libc_version):
    op = set(x.strip() for x in ops.replace("，", ",").split(",") if x.strip())
    has_add = "add" in op
    has_edit = "edit" in op
    has_free = "free" in op
    has_show = "show" in op
    # 与 heap_triage 的推荐顺序对齐：tcache_poison 优先；无 edit 时先泄露
    if has_add and has_free and has_edit:
        if feats.get("hooks_available") is False and has_show:
            return "tcache_poison", ["fsop", "unsorted_leak", "uaf"]
        return "tcache_poison", ["unsorted_leak", "uaf", "fastbin_dup", "fsop"]
    if has_add and has_free and has_show:
        return "unsorted_leak", ["tcache_poison", "uaf", "fsop"]
    if has_free and (has_edit or has_show):
        return "uaf", ["tcache_poison", "unsorted_leak", "fastbin_dup"]
    if has_add and has_free:
        return "fastbin_dup", ["tcache_poison", "uaf"]
    return "tcache_poison", ["unsorted_leak", "fastbin_dup", "uaf"]


def _steps_for(tech, feats, target, libc_version, arch):
    bits = 32 if str(arch).lower() in ("i386", "x86", "32") else 64
    sl = feats.get("safe_linking")
    hooks = feats.get("hooks_available")
    tcache_key = feats.get("tcache_key")
    ver = feats.get("version", "unknown")
    steps = []
    def step(title, detail):
        steps.append({"order": len(steps) + 1, "title": title, "detail": detail})

    if tech == "unsorted_leak":
        step("分配大 chunk（> tcache 上限）",
             "64-bit 下分配 2 个大小约 0x420–0x500 的 chunk（例如 malloc(0x418)），确保 size 落在 unsorted bin 范围；必要时用 2 个隔离 chunk 防止与 top 合并。")
        step("释放进 unsorted bin",
             "free 其中一个 chunk（不要立即 free 相邻 top chunk），此时其 fd/bk 写入 main_arena 相关地址；同 size 再次 malloc 前先读泄露。")
        step("show 读取 fd/bk 泄露 libc",
             "用程序的 show/print 操作读取已释放 chunk 的 user data 前 16 字节：fd 常为 main_arena+0x60（64-bit，glibc 2.27+，具体以目标 libc 的 pwntools 符号为准）。")
        step("计算 libc_base 并保存",
             "libc_base = leaked_fd - libc.sym['main_arena'] - 0x60（用目标版本 libc 校验；若只泄 bk 同理 bk=main_arena+0x60，先确认 main_arena 偏移）。")
        step("转二阶段写目标",
             "拿到 libc_base 后：若 __free_hook 可用（<2.34）用 tcache poisoning 写 __free_hook=system 再 free('/bin/sh')；≥2.34 转向 stdout/FSOP（见 fsop 步骤）。")
        if sl is True:
            step("记录 safe-linking 约束",
                 "后续 tcache/fastbin fd 编码使用 PROTECT_PTR(pos, ptr) = (pos >> 12) ^ ptr，其中 pos 是 fd 字段地址（chunk user data 起始处）；需要 heap 地址泄露。")
        return steps

    if tech == "tcache_poison":
        step("确认 tcache 状态与目标 size",
             "tcache 每个 size 默认最多 7 个空闲 chunk；释放目标 size chunk 后，其 user data 第一个 qword 即 tcache next（fd）指针，第二个 qword（glibc ≥2.29）是 key。")
        step("制造/利用 UAF 写 fd",
             "释放一个大小相同的 chunk（记为 A）。通过 UAF/edit 或越界写修改 A 的 fd 字段，使其指向目标地址。")
        if sl is True:
            step("safe-linking 编码 fd",
                 "glibc ≥2.32 启用 safe-linking：encoded_fd = target ^ (fd_addr >> 12)。fd_addr 是存放 fd 的位置地址（chunk A 的 user data 起始，chunk+0x10）；若只知道低 12 位对齐/部分地址，先通过 show 泄露 heap 基址。")
        elif sl is None:
            step("按可能启用 safe-linking 的写法准备",
                 "glibc 版本未确认：先按 safe-linking 启用（≥2.32）准备编码 fd；若实测低版本 libc，直接写 target 地址。")
        else:
            step("无需 safe-linking 编码",
                 "当前 glibc 判断为 <2.32（或显式关闭 safe-linking）：fd 直接写 target 明文地址。")
        if tcache_key:
            step("处理 tcache key 检查（double free 防护）",
                 "glibc ≥2.29 释放时会在 chunk+8 写 tcache key；若要二次释放同一 chunk，先通过 UAF edit 将 key 清零/改值，或在 chunk 被重新 malloc 取出后已无 key。")
        step("两次 malloc 拿到目标地址",
             "连续两次分配同 size：第一次返回原 chunk A（tcache head 变为编码后的 target），第二次返回 target；若返回地址不对，检查 target 是否 16 字节对齐（malloc 对齐校验）。")
        if target == "__free_hook":
            step("覆盖 __free_hook 并触发 system",
                 "向 target（__free_hook）写入 system 地址；再分配一块写 '/bin/sh\\x00' 的 chunk 并 free 它，触发 __free_hook('/bin/sh') 得 shell。")
        elif target == "__malloc_hook":
            step("覆盖 __malloc_hook / one_gadget",
                 "写入 one_gadget（需满足约束）或 realloc+one_gadget 链到 __malloc_hook，再触发 malloc；新 glibc 下 one_gadget 约束较严，优先 __free_hook。")
        elif target == "stdout":
            step("转 stdout / FSOP 路线",
                 "将目标改为 _IO_2_1_stdout_ 结构：先构造伪造 FILE 或利用 stdout 指针泄露 libc，再按 glibc 版本选择 _IO_file_jumps（<2.34）或 _IO_wfile_jumps（≥2.34）完成任意写/执行；先跑 unsorted_leak 获取 libc_base。")
        else:
            step("向目标写入利用数据",
                 "按所选 target（%s）写入对应函数指针/结构；若目标是 libc 内符号，先确认 target 地址与 libc_base 的偏移。" % target)
        return steps

    if tech == "fastbin_dup":
        step("填满或绕过 tcache",
             "glibc ≥2.26 默认优先进 tcache（7 个/size）：先释放 7 个同 size chunk 填满 tcache，或确认目标是 ≤0x80 的 fastbin size；否则 free 两次同一 chunk 会被 tcache 拦截。")
        step("构造 double free",
             "经典顺序 free(A) → free(B) → free(A)，或利用 UAF 改写 fastbin fd；glibc ≥2.29 若同一 chunk 在 tcache key 检查范围，需清 key 或先经过 tcache。")
        step("三次 malloc 拿重复 chunk",
             "fastbin LIFO 链为 A→B→A：三次 malloc 返回 A、B、A，第三份指针仍可 edit，形成 dup。")
        step("覆写 fd 到目标-0x10",
             "将 A 的 fd 改为 target-0x10（按 size 对齐）；fastbin 取回时会检查 chunk size 字段是否匹配，必要时在 target 附近寻找合法 size 值（如 __free_hook-0x8 或 malloc_hook-0x23 技巧）。")
        if sl is True:
            step("safe-linking 处理",
                 "glibc ≥2.32 fastbin fd 同样用 PROTECT_PTR 编码：fd = target ^ (chunk_fd_addr >> 12)；需要 heap 地址泄露。")
        if target == "__free_hook":
            step("覆写 __free_hook 并 gets shell",
                 "最终 malloc 到 __free_hook 写入 system，再 free 内容为 '/bin/sh' 的 chunk（glibc <2.34 才存在 __free_hook）。")
        elif target == "stdout":
            step("或转 FSOP/stdout 路线",
                 "glibc ≥2.34 无 hook：利用重复分配/泄露 libc 后写 stdout 或 exit_funcs 完成控制流。")
        else:
            step("写入目标", "在取得目标地址的 malloc 上写入目标数据（%s）。" % target)
        return steps

    if tech == "uaf":
        step("确认悬空指针与对象布局",
             "定位程序在 free 后未清空指针的位置（edit/show 仍能对已释放 chunk 操作）；记录 chunk 大小、结构偏移与菜单编号。")
        step("同 size 重新分配制造重叠",
             "释放一个对象后，再 add 一个相同 size 的对象（或使用 tcache/fastbin 重用）；让两个逻辑对象指向同一 chunk（overlap）。")
        step("通过 show 泄露 / edit 篡改",
             "用 show 读取已释放或重叠 chunk 的 libc/heap 指针；用 edit 修改另一对象的函数指针/长度/数据区，为 tcache poisoning 或 FSOP 铺路。")
        if sl is True:
            step("heap 地址与 safe-linking",
                 "safe-linking 下写 fd 需要 heap 地址（chunk_addr>>12）；优先用 UAF show 泄露 heap chunk 自身地址（如空闲 chunk 的 fd 低 12 位可推断）或利用已知映射。")
        step("升级为任意写",
             "拿到 libc/heap 后按场景转 tcache poisoning（写 __free_hook / stdout）或 unsorted bin 攻击；若 glibc ≥2.34 优先 fsop 路线。")
        return steps

    if tech == "house_of_force":
        step("定位 top chunk 并确认可控溢出",
             "找到程序堆顶（top chunk，初始 brk 后通常是首个 malloc 之后的位置）；需要越界写/UAF 改写 top chunk 的 size 字段为 0xFFFFFFFFFFFFFFFF（-1）且无完整性校验。")
        step("计算目标偏移并分配",
             "request = target - top_chunk_addr - 0x10（64-bit）；先 malloc(request) 把 top 移动到目标附近（注意请求大小需能通过 size 检查），再 malloc(0x10) 返回 target。")
        step("写入目标与版本限制",
             "向 target 写 payload（如 __free_hook、__malloc_hook 或全局函数指针）；glibc ≥2.29 对 top chunk size 有更严格检查，成功率取决于目标版本，建议先验证。")
        return steps

    if tech == "fsop":
        step("先拿到 libc 基址与任意写",
             "用 unsorted_leak 泄露 libc（或 show stdout 结构）；用 tcache poisoning / 越界写获得对 libc 数据区的写入能力。")
        step("选择目标结构（按 glibc 版本）",
             "glibc ≥2.34 无 __free_hook：常见目标是 _IO_2_1_stdout_、_IO_2_1_stderr_、_IO_list_all 或 __exit_funcs；需要满足 vtable 校验与 wide_data 链。")
        step("构造 fake FILE / wide_data",
             "按 libc 版本查 _IO_wfile_jumps / _IO_wfile_overflow / _IO_wdoallocbuf 等调用链；把伪造的 FILE 写回 stdout 或让 _IO_list_all 指向它，注意 _IO_vtable_check 与 pointer guard（如需要）。")
        step("触发刷新",
             "调用 exit/程序正常返回/puts 刷新 stdout 触发目标函数指针；模板仅给骨架，需按 libc 偏移与约束补全。")
        return steps

    if tech == "largebin_attack":
        step("准备 large bin chunk 与 unsorted bin 链",
             "分配并释放两个 large 尺寸 chunk（例如 0x430、0x440 以上），先让它们进入 unsorted bin，再通过一次 malloc 触发排序进 large bin。")
        step("利用 bk_nextsize 写目标",
             "通过 UAF/edit 修改 large bin chunk 的 bk_nextsize（glibc 2.30+ 对 bk_nextsize 有检查，需配合 unsorted bin 中 chunk 的 bk 链），把目标地址写入 global_max_fast 或任意指针。")
        step("把任意写转成控制流",
             "拿到 libc_base 后可写 __free_hook（<2.34）/ FSOP（≥2.34）；该路线对版本与布局敏感，先用 heap_triage + libc 确认版本。")
        return steps

    step("通用堆路线", "按 tcache_poison / unsorted_leak 组合推进；若版本未知先用 unsorted_leak 泄 libc。")
    return steps


def plan(technique, libc_version, safe_linking, ops, target, arch):
    ver_in = (libc_version or "").strip()
    if ver_in.lower() in ("", "auto", "unknown"):
        ver_in = ""
    feats = features_for_version(ver_in, safe_linking or "auto")
    if technique in ("", "auto"):
        tech, alts = _auto_technique(ops, feats, ver_in)
    else:
        if technique not in SUPPORTED:
            return {"ok": False, "error": "不支持的 technique：%s（可选：%s）" % (technique, ", ".join(["auto"] + SUPPORTED))}
        tech = technique
        alts = [t for t in (["unsorted_leak", "tcache_poison", "uaf", "fsop"] if tech != "unsorted_leak" else ["tcache_poison", "uaf", "fsop"]) if t != tech]

    # 目标选择：显式 target 优先；auto 时 hooks 可用 → __free_hook；否则 stdout
    tgt = (target or "").strip()
    if not tgt or tgt == "auto":
        if tech in ("unsorted_leak",):
            tgt = "libc_leak"
        elif tech == "fsop":
            tgt = "stdout"
        elif feats.get("hooks_available") is False:
            tgt = "stdout"
        elif tech == "uaf":
            tgt = "__free_hook"
        else:
            tgt = "__free_hook"
    steps = _steps_for(tech, feats, tgt, ver_in, arch)
    pitfalls = []
    if feats.get("safe_linking"):
        pitfalls.append("safe-linking 已启用：写 fd 必须编码为 (addr>>12) ^ ptr，且需要 heap 地址；对齐错误会让 malloc 崩溃。")
    if feats.get("tcache_key"):
        pitfalls.append("glibc ≥2.29 tcache key 检查：double free 前需清 key 或先 malloc 取出。")
    if feats.get("hooks_available") is False:
        pitfalls.append("glibc ≥2.34 无 __free_hook/__malloc_hook：不要照搬老 exp，改走 stdout/FSOP 或 exit handlers。")
    if feats.get("version_tuple") is None:
        pitfalls.append("glibc 版本未知：先用 --libc 传 libc.so.6 或泄露 libc 地址确认版本，再决定 safe-linking/target。")
    if feats.get("glibc_ge_230"):
        pitfalls.append("glibc ≥2.30 对 large bin bk_nextsize / top chunk 校验更严格；unsorted bin 泄露请使用 main_arena 偏移按具体 libc 校验。")
    pitfalls.append("malloc 返回地址需 16 字节对齐；目标附近常需寻找合法 size 字段（尤其 fastbin dup）。")
    summary = "推荐 %s → 目标 %s（glibc %s，safe-linking=%s）" % (tech, tgt, feats.get("version", "unknown"), feats.get("safe_linking"))
    return {
        "ok": True,
        "technique": tech,
        "technique_label": TECH_LABELS.get(tech, tech),
        "alternatives": alts,
        "target": tgt,
        "libc": {"version": feats.get("version"), "features": feats},
        "steps": steps,
        "pitfalls": pitfalls,
        "summary": summary,
        "hint": "把 technique/target/libc_version/safe_linking 填入 pwn_heap_template 可生成 scripts/exp.py 骨架",
    }


def main():
    ap = argparse.ArgumentParser(description="Pwn 堆利用路线规划（步骤 / 前置条件 / 目标地址建议 / glibc 特征）")
    ap.add_argument("--technique", default="auto", help="利用技术：auto/%s" % "/".join(SUPPORTED))
    ap.add_argument("--libc-version", default="", help="glibc 版本，如 2.31 / 2.35（空=未知）")
    ap.add_argument("--safe-linking", default="auto", help="safe-linking：auto/on/off")
    ap.add_argument("--ops", default="", help="已识别的菜单操作：逗号分隔 add,edit,free,show")
    ap.add_argument("--target", default="auto", help="目标：auto/__free_hook/__malloc_hook/stdout/exit_funcs 等")
    ap.add_argument("--arch", default="amd64", help="架构：amd64/i386（影响默认 chunk 尺寸）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    res = plan(a.technique, a.libc_version, a.safe_linking, a.ops, a.target, a.arch)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
        return 0 if res.get("ok") else 2
    if not res.get("ok"):
        print("[!] " + res.get("error", "规划失败"))
        return 2
    f = res["libc"]["features"]
    log = [
        "[HeapPlanner] %s" % res["summary"],
        "  glibc=%s safe-linking=%s tcache=%s tcache_key=%s hooks=%s" % (
            f.get("version"), f.get("safe_linking"), f.get("tcache"), f.get("tcache_key"), f.get("hooks_available")),
        "  路线：%s（备选：%s）" % (res["technique"], ", ".join(res["alternatives"]) or "-"),
    ]
    for s in res["steps"]:
        log.append("  %d. %s" % (s["order"], s["title"]))
        log.append("     " + s["detail"])
    log.append("  坑点：")
    for p in res["pitfalls"]:
        log.append("    - " + p)
    print("\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())
