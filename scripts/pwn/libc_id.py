#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""libc_id.py — libc 版本指纹识别（CTFkit · pwn 原创）

两种用法：
  * --last12 0x???：已知某个符号地址的低 12 位（页内偏移），在内置常见 libc 指纹表里找候选；
  * --leak 0x7f... --symbol puts/read/...：用泄露地址减去符号偏移得到 libc 基址，再反推低 12 位匹配。

纯标准库；内置表是常见 Ubuntu/Debian glibc 的 puts/read/system 低 12 位指纹（教学用，命中不代表唯一）。
"""
import argparse
import json
import sys

# 内置指纹：libc 名称 → 关键符号低 12 位（0x000~0xfff）
FINGERPRINTS = [
    {"name": "libc6_2.31-0ubuntu9.9_amd64", "os": "Ubuntu 20.04", "puts": 0x870, "read": 0x110, "system": 0x52290 & 0xFFF, "binsh": 0x1B75AA & 0xFFF},
    {"name": "libc6_2.35-0ubuntu3.1_amd64", "os": "Ubuntu 22.04", "puts": 0x80E50 & 0xFFF, "read": 0x1148D0 & 0xFFF, "system": 0x50D60 & 0xFFF, "binsh": 0x1D8678 & 0xFFF},
    {"name": "libc6_2.27-3ubuntu1.6_amd64", "os": "Ubuntu 18.04", "puts": 0x809C0 & 0xFFF, "read": 0x110070 & 0xFFF, "system": 0x4F550 & 0xFFF, "binsh": 0x1B3E1A & 0xFFF},
    {"name": "libc-2.23.so (glibc 2.23)", "os": "Ubuntu 16.04", "puts": 0x6F690 & 0xFFF, "read": 0xF7250 & 0xFFF, "system": 0x45390 & 0xFFF, "binsh": 0x18CD57 & 0xFFF},
    {"name": "libc6_2.36-9+deb12u4_amd64", "os": "Debian 12", "puts": 0x77980 & 0xFFF, "read": 0x1148E0 & 0xFFF, "system": 0x50D70 & 0xFFF, "binsh": 0x1D8678 & 0xFFF},
]
SYMBOLS = ("puts", "read", "system", "binsh")


def parse_int(s):
    s = str(s).strip().replace("_", "")
    if s.lower().startswith("0x"):
        return int(s, 16)
    return int(s, 0)


def match_last12(last12, symbol=None):
    hits = []
    for fp in FINGERPRINTS:
        if symbol:
            if fp.get(symbol) == last12:
                hits.append(dict(fp))
        else:
            matched = [s for s in SYMBOLS if fp.get(s) == last12]
            if matched:
                item = dict(fp)
                item["matched_symbols"] = matched
                hits.append(item)
    return hits


def main():
    ap = argparse.ArgumentParser(description="libc 版本指纹识别（泄露地址低 12 位 / 泄露地址反推基址）")
    ap.add_argument("--last12", help="符号地址低 12 位（如 0x870）")
    ap.add_argument("--leak", help="泄露的实际地址（如 puts 打印值）")
    ap.add_argument("--symbol", default="", help="泄露符号名（puts/read/system）或已知偏移 0x...")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        symbol = None
        if a.symbol and a.symbol in SYMBOLS:
            symbol = a.symbol
        if a.last12 is not None:
            v = parse_int(a.last12) & 0xFFF
        elif a.leak is not None:
            leak = parse_int(a.leak)
            if a.symbol and a.symbol.lower().startswith("0x"):
                off = parse_int(a.symbol)
            else:
                off = None
            if off is not None:
                base = leak - off
                v = base & 0xFFF
            else:
                v = leak & 0xFFF
        else:
            raise ValueError("需要 --last12 或 --leak")
    except (ValueError, TypeError) as e:
        print(json.dumps({"ok": False, "error": "参数解析失败: %s" % e}, ensure_ascii=False)); return 2

    hits = match_last12(v, symbol)
    r = {"ok": True, "last12": "0x%03x" % v, "symbol_filter": symbol,
         "candidate_count": len(hits), "candidates": hits,
         "verdict": "matched" if hits else "unknown",
         "note": "命中不唯一：低 12 位相同很常见，需配合其他符号或 /proc/pid/maps 确认"}
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[libc_id] 低 12 位 = 0x%03x，候选 %d 个" % (v, len(hits)))
        for h in hits:
            print("  - %s（%s）puts=0x%03x read=0x%03x system=0x%03x" % (h["name"], h["os"], h["puts"], h["read"], h["system"]))
        if not hits:
            print("  未命中内置表：试 --leak + --symbol <偏移> 反推，或用 pwn_libc_database 外部库比对")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)