#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""system_map.py — System.map / kallsyms 文本解析：按符号名模糊查地址、按地址反查最近符号+偏移（CTFkit · 内核原创 · 第 20 轮）

vmlinux 对应的 System.map（或 /proc/kallsyms 导出）是 `地址 类型 符号名` 每行一条：
  ffffffff81000000 T _stext
  ffffffff8109a2c0 T commit_creds
用法：--symbol cred（子串找 commit_creds / prepare_kernel_cred）、--addr 0xffffffff8109a2e0（找最近符号 + 偏移）、--grep 正则过滤。

用法示例：
    python scripts/kernel/system_map.py --file System.map --symbol cred
    python scripts/kernel/system_map.py --file System.map --addr 0xffffffff8109a2e0 --json
"""
import argparse
import json
import os
import re
import sys

LINE_RE = re.compile(r"^([0-9a-fA-F]{8,16})\s+([A-Za-z])\s+(\S+)")


def load(p):
    syms = []
    with open(p, "rb") as f:
        for raw in f.read().decode("utf-8", "replace").splitlines():
            m = LINE_RE.match(raw.strip())
            if m:
                syms.append({"addr": int(m.group(1), 16), "type": m.group(2), "name": m.group(3)})
    syms.sort(key=lambda s: s["addr"])
    return syms


def main():
    ap = argparse.ArgumentParser(description="System.map / kallsyms 解析：按符号名模糊查地址、按地址反查最近符号+偏移",
                                 epilog="示例: system_map.py --file System.map --addr 0xffffffff8109a2e0 --json")
    ap.add_argument("--file", required=True, help="System.map / kallsyms 文本")
    ap.add_argument("--symbol", default="", help="符号名子串（不区分大小写），如 cred / modprobe")
    ap.add_argument("--addr", default="", help="十六进制地址，反查最近符号与偏移")
    ap.add_argument("--grep", default="", help="正则过滤符号名")
    ap.add_argument("--top", type=int, default=20, help="最多列出 N 条（默认 20）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        syms = load(a.file)
    except Exception as e:
        return fail("解析失败: %s" % e)
    if not syms:
        return fail("没解析出任何符号行（格式应为 `地址 类型 名字`）")

    matches, resolved = [], None
    if a.symbol or a.grep:
        if a.grep:
            try:
                rx = re.compile(a.grep)
            except re.error as e:
                return fail("--grep 正则非法: %s" % e, 2)
            matches = [s for s in syms if rx.search(s["name"])]
        else:
            kw = a.symbol.lower()
            matches = [s for s in syms if kw in s["name"].lower()]
            matches.sort(key=lambda s: (len(s["name"]), s["name"]))
        matches = matches[:max(1, a.top)]
    if a.addr:
        try:
            t = int(a.addr, 16)
        except ValueError:
            return fail("--addr 要是十六进制（0x…）", 2)
        lo = None
        hi = None
        for s in syms:
            if s["addr"] <= t:
                lo = s
            else:
                hi = s
                break
        if lo:
            resolved = {"addr": "0x%x" % t, "name": lo["name"], "type": lo["type"], "symbol_addr": "0x%x" % lo["addr"],
                        "offset": "0x%x" % (t - lo["addr"]), "next_symbol": hi["name"] if hi else None,
                        "next_addr": ("0x%x" % hi["addr"]) if hi else None}
    fmt = lambda s: {"addr": "0x%x" % s["addr"], "type": s["type"], "name": s["name"]}
    log = ["[System.map] 共 %d 个符号" % len(syms)]
    for s in matches:
        log.append("  %s %s %s" % ("0x%016x" % s["addr"], s["type"], s["name"]))
    if resolved:
        log.append("  0x%x → 最近符号 %s + 0x%x（下个符号 %s）" % (int(a.addr, 16), resolved["name"], int(resolved["offset"], 16), resolved["next_symbol"] or "-"))
    if not matches and not resolved:
        log.append("  （给了 --symbol/--grep 或 --addr 才有查询结果）")
    payload = {"ok": True, "symbols_total": len(syms), "matches": [fmt(s) for s in matches], "resolve": resolved}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())