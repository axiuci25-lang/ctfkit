#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rop_planner.py — ROP 链可达性规划（CTFkit · pwn 原创）

输入可用 gadget 列表（每行一条，如 `0x401234: pop rdi; ret`），目标为调用
`system("/bin/sh")` 或 `execve("/bin/sh",0,0)`：
  * 校验所需 gadget（pop rdi / ret / syscall）是否存在；
  * 给出链顺序与每步地址、缺失项与替代建议、栈布局字节数估算。
纯标准库，不依赖 ROPgadget / pwntools。
"""
import argparse
import json
import re
import sys

GADGET_NEEDS = {
    "system": ["pop rdi", "ret"],
    "execve": ["pop rdi", "pop rsi", "pop rdx", "syscall"],
}


def parse_gadgets(lines):
    out = []
    for i, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^(0x[0-9a-fA-F]+)\s*[:\-]\s*(.+)$", line)
        if m:
            addr, ins = m.group(1), m.group(2).strip()
        else:
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].lower().startswith("0x"):
                addr, ins = parts[0], parts[1].strip()
            else:
                addr, ins = None, line
        ins_norm = normalize(ins)
        out.append({"line": i, "addr": addr, "ins": ins, "norm": ins_norm})
    return out


def normalize(ins):
    s = ins.lower()
    s = re.sub(r"\s+", " ", s).strip()
    s = s.rstrip(";").strip()
    return s


def find(gadgets, need):
    need_n = normalize(need)
    exact = [g for g in gadgets if g["norm"] == need_n]
    if exact:
        return exact
    # 允许后缀匹配（pop rdi; ret 里含 pop rdi）
    return [g for g in gadgets if need_n in g["norm"]]


def plan(gadgets, mode, have_binsh=True):
    needs = list(GADGET_NEEDS[mode])
    if not have_binsh:
        needs.append("mov [rsp+..], rdi ; ret 或 write /bin/sh")
    found, missing = {}, []
    for n in needs:
        hits = find(gadgets, n)
        if hits:
            found[n] = hits
        else:
            missing.append(n)
    chain = []
    if not missing:
        order = ["pop rdi"] + ([] if mode == "system" else ["pop rsi", "pop rdx"]) + ([] if mode == "system" else ["syscall"])
        if "ret" in found and mode == "system":
            order.insert(1, "ret")
        for n in order:
            g = found[n][0]
            chain.append({"gadget": n, "addr": g["addr"], "raw": g["ins"]})
    # 栈布局：64 位每格 8 字节
    if mode == "system":
        slots = ["padding", "pop rdi", "binsh", "ret(对齐)", "system"] if "ret" in found else ["padding", "pop rdi", "binsh", "system"]
    else:
        slots = ["padding", "pop rdi", "binsh", "pop rsi", "0", "pop rdx", "0", "syscall"]
    payload_bytes = len(slots) * 8
    verdict = "plannable" if not missing else "missing_gadgets"
    return {
        "ok": True, "mode": mode, "gadget_count": len(gadgets),
        "needs": needs, "found": {k: [{"addr": g["addr"], "ins": g["ins"]} for g in v] for k, v in found.items()},
        "missing": missing, "chain": chain, "slots": slots,
        "payload_bytes_excl_padding": payload_bytes, "verdict": verdict,
        "tips": (["补 ret 做 16 字节栈对齐（Ubuntu 18.04+ system 需要）"] if mode == "system" and not find(gadgets, "ret") else [])
                + (["缺 pop rdx：试 ret2csu / __libc_csu_init 万能 gadget"] if mode == "execve" and "pop rdx" in missing else []),
    }


def main():
    ap = argparse.ArgumentParser(description="ROP 链可达性规划（gadget 列表 → 链顺序 / 缺失项）")
    ap.add_argument("--gadgets", help="gadget 文件（每行 `0xaddr: insn; ret`）")
    ap.add_argument("--text", help="直接传入 gadget 文本（换行分隔）")
    ap.add_argument("--mode", choices=["system", "execve"], default="system")
    ap.add_argument("--no-binsh", action="store_true", help="libc 里没有 /bin/sh 字符串，需要自行写入")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        if bool(a.gadgets) == (a.text is not None):
            raise ValueError("需要 --gadgets 或 --text（二选一）")
        raw = open(a.gadgets, "r", encoding="utf-8", errors="replace").read() if a.gadgets else a.text
    except (ValueError, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2
    gadgets = parse_gadgets(raw.splitlines())
    if not gadgets:
        print(json.dumps({"ok": False, "error": "没有解析到任何 gadget"}, ensure_ascii=False)); return 2
    r = plan(gadgets, a.mode, have_binsh=not a.no_binsh)
    r["parsed"] = len(gadgets)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[rop_planner] mode=%s gadgets=%d verdict=%s" % (r["mode"], r["gadget_count"], r["verdict"]))
        for c in r["chain"]:
            print("  %-10s %s  %s" % (c["gadget"], c["addr"] or "-", c["raw"]))
        if r["missing"]:
            print("  缺失：%s" % ", ".join(r["missing"]))
        print("  栈布局：%s（%d 字节，不含 padding 长度）" % (" | ".join(r["slots"]), r["payload_bytes_excl_padding"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)