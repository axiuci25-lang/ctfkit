#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bin_grep.py — 二进制十六进制/文本模式搜索（CTFkit · misc 原创）

在任意二进制文件中按十六进制字节串（--hex）或文本（--text）搜索全部偏移，
输出 offset / 十六进制偏移 / 上下文 hex+ascii；纯标准库，--json 结构化。
"""
import argparse
import json
import sys


def parse_hex(s):
    t = "".join(s.split()).replace("0x", "").replace("0X", "")
    if not t:
        raise ValueError("hex 模式为空")
    if len(t) % 2:
        raise ValueError("hex 长度必须为偶数（收到 %d 个字符）" % len(t))
    return bytes.fromhex(t)


def to_ascii(b):
    return "".join(chr(x) if 32 <= x < 127 else "." for x in b)


def find_all(data, needle, max_hits):
    hits = []
    start = 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            break
        hits.append(i)
        if len(hits) >= max_hits:
            break
        start = i + max(1, len(needle))
    return hits


def main():
    ap = argparse.ArgumentParser(description="二进制模式搜索（hex / text）")
    ap.add_argument("--file", required=True, help="目标二进制文件")
    ap.add_argument("--hex", help="十六进制字节串，如 89 50 4e 47 或 0x89504e47")
    ap.add_argument("--text", help="文本字节串（UTF-8）")
    ap.add_argument("--max", type=int, default=50, help="最多输出命中数（默认 50）")
    ap.add_argument("--context", type=int, default=8, help="上下文字节数（默认 8）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        if bool(a.hex) == (a.text is not None):
            raise ValueError("--hex 与 --text 二选一")
        if a.max <= 0 or a.context < 0:
            raise ValueError("--max 必须 >0，--context 必须 >=0")
        if a.hex:
            needle = parse_hex(a.hex)
            ptype = "hex"
        else:
            needle = a.text.encode("utf-8")
            ptype = "text"
            if not needle:
                raise ValueError("text 模式为空")
        with open(a.file, "rb") as f:
            data = f.read()
    except (ValueError, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2

    ctx = a.context
    offsets = find_all(data, needle, a.max)
    matches = []
    for off in offsets:
        lo = max(0, off - ctx)
        hi = min(len(data), off + len(needle) + ctx)
        chunk = data[lo:hi]
        matches.append({"offset": off, "hex_offset": "0x%x" % off,
                        "context_offset": lo, "context_hex": chunk.hex(),
                        "context_ascii": to_ascii(chunk)})
    total = len(find_all(data, needle, 10**9))
    r = {"ok": True, "file": a.file, "size": len(data), "pattern_type": ptype,
         "pattern_hex": needle.hex(), "pattern_len": len(needle),
         "match_count": len(matches), "total_matches": total, "truncated": total > len(matches),
         "matches": matches, "verdict": "found" if total else "none"}
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[bin_grep] %d 次命中（显示 %d，文件 %d 字节）pattern=%s" % (total, len(matches), len(data), needle.hex()))
        for m in matches:
            print("  @0x%x  %s  |%s|" % (m["offset"], m["context_hex"], m["context_ascii"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)