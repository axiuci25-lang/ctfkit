#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ksym_from_log.py — 从 dmesg / oops / panic 日志里抽取崩溃点、调用栈符号、64 位内核地址（CTFkit · 内核 kernel 原创 · 第 15 轮）

内核题常给一段 oops 日志：`RIP: 0010:vuln_ioctl+0x4b/0x100`、Call Trace 里 `commit_creds+0x1a/0x2b0`、
寄存器行 `RSP: ... ffffc9000000ff00`、或泄露的内核指针 `ffffffff81234567`。
本工具提取：崩溃函数+偏移（RIP）、调用栈里的符号（去重）、所有 16 位十六进制内核地址（去重），
方便你算「泄露的基址 / 函数偏移」或确定接下来该找哪个 gadget。

用法示例：
    python scripts/kernel/ksym_from_log.py --file oops.log
    python scripts/kernel/ksym_from_log.py --file dmesg.txt --json
"""
import argparse
import json
import os
import re
import sys

RIP_SYM_RE = re.compile(r"RIP:\s*(?:[0-9a-fA-F]{4}:)?\s*([A-Za-z_][\w.${}]*)\s*\+\s*0x([0-9a-fA-F]+)")
RIP_ADDR_RE = re.compile(r"RIP:\s*(?:[0-9a-fA-F]{4}:)?\s*((?:0x)?[0-9a-fA-F]{16})")
SYM_RE = re.compile(r"([A-Za-z_][\w.${}]*)\s*\+\s*0x([0-9a-fA-F]+)/0x[0-9a-fA-F]+")
ADDR_RE = re.compile(r"(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{16})(?![0-9a-fA-F])")


def main():
    ap = argparse.ArgumentParser(description="从 dmesg/oops 日志提取 RIP 崩溃函数、调用栈符号、16 位十六进制内核地址",
                                 epilog="示例: ksym_from_log.py --file oops.log --json")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--file", help="日志文件（dmesg / oops / panic 输出）")
    g.add_argument("--text", help="直接给日志文本（含换行用引号）")
    ap.add_argument("--max", type=int, default=30, help="符号/地址最多列多少（默认 30）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if a.file:
        if not os.path.isfile(a.file):
            return fail("文件不存在: %s" % a.file, 2)
        try:
            text = open(a.file, encoding="utf-8", errors="replace").read()
        except OSError as e:
            return fail("读取失败: %s" % e)
    else:
        text = a.text or ""
    rip, symbols, addrs = None, [], []
    seen_sig, seen_addr = set(), set()
    for no, line in enumerate(text.splitlines(), 1):
        if rip is None:
            m = RIP_SYM_RE.search(line)
            if m:
                rip = {"symbol": m.group(1), "offset": "0x" + m.group(2).lower(), "addr": None, "line": no}
            else:
                m = RIP_ADDR_RE.search(line)
                if m:
                    raw = m.group(1)
                    addr = "0x" + raw.lower().replace("0x", "")
                    rip = {"symbol": "", "offset": "", "addr": addr, "line": no}
        m = SYM_RE.search(line)
        if m:
            name = m.group(1)
            if name not in ("RIP", "Call") and not name.lower().startswith(("ffff", "0x")):
                sig = (name, "0x" + m.group(2).lower())
                if sig not in seen_sig:
                    seen_sig.add(sig)
                    symbols.append({"name": name, "offset": sig[1], "line": no})
        for am in ADDR_RE.finditer(line):
            addr = "0x" + am.group(1).lower()
            if addr not in seen_addr:
                seen_addr.add(addr)
                addrs.append(addr)
    # 行里 RIP 的地址也会进 addresses；没关系，保留
    unique_syms = []
    for s in symbols:
        if s["name"] not in unique_syms:
            unique_syms.append(s["name"])
    log = ["[oops 符号] 行 %d | RIP %s | 栈符号 %d 个（去重 %d）| 16 位地址 %d 个" % (
        len(text.splitlines()), (rip["symbol"] + "+" + rip["offset"]) if rip and rip["symbol"] else ((rip["addr"]) if rip else "-"), len(symbols), len(unique_syms), len(addrs))]
    for s in symbols[:a.max]:
        log.append("  栈: %s+%s  (第 %d 行)" % (s["name"], s["offset"], s["line"]))
    if addrs:
        log.append("  地址: " + ", ".join(addrs[:a.max]))
        log.append("  提示: 内核基址通常 0xffffffff81000000 起；若泄露地址形如 0xffffffff8xxxxxxx，基址 = 地址 - 低 28 位偏移（对齐 0x1000000 再核对符号表）")
    if not rip and not symbols and not addrs:
        log.append("  （没找到 RIP/符号/地址；确认日志是完整 oops 文本？）")
    payload = {"ok": True, "rip": rip, "symbols": symbols[:a.max], "unique_symbols": unique_syms[:a.max],
               "addresses": addrs[:a.max], "address_count": len(addrs)}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())