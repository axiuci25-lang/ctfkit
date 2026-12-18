#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""unicode_escape_tool.py — 混合转义/编码自动解码（CTFkit · crypto 原创）

自动迭代解码残留的 \uXXXX / \xXX / 八进制 \NNN / HTML 实体（&#x..; &#..;）/ URL %XX，
直到结果稳定或达到深度上限；也支持把非 ASCII 编码成 \uXXXX。
"""
import argparse
import html
import json
import re
import sys
import urllib.parse


def decode_once(s):
    before = s
    # \uXXXX (only BMP; do not touch \\u literal double-backslash)
    try:
        s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    except Exception:
        pass
    # \UXXXXXXXX
    def u8(m):
        try:
            return chr(int(m.group(1), 16))
        except Exception:
            return m.group(0)
    s = re.sub(r"\\U([0-9a-fA-F]{8})", u8, s)
    # \xNN
    s = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)
    # octal \NNN
    s = re.sub(r"\\([0-7]{2,3})", lambda m: chr(int(m.group(1), 8)), s)
    # HTML entities (numeric & named)
    if re.search(r"&(#x?[0-9a-fA-F]+|[a-zA-Z]+);", s):
        s = html.unescape(s)
    # percent-encoding (only if %XX present)
    if re.search(r"%[0-9a-fA-F]{2}", s):
        s = urllib.parse.unquote(s)
    return s


def decode_iter(s, depth):
    rounds = 0
    seen = {s}
    while rounds < depth:
        nxt = decode_once(s)
        if nxt == s:
            break
        s = nxt
        rounds += 1
        if s in seen:
            break
        seen.add(s)
    return s, rounds


def encode_unicode(s):
    out = []
    for ch in s:
        o = ord(ch)
        if 32 <= o < 127:
            out.append(ch)
        elif o <= 0xFFFF:
            out.append("\\u%04x" % o)
        else:
            out.append("\\U%08x" % o)
    return "".join(out)


def main():
    ap = argparse.ArgumentParser(description="混合转义/编码自动解码（\\u \\x 八进制 HTML实体 URL编码）")
    ap.add_argument("--text", help="直接传入文本")
    ap.add_argument("--file", help="文本文件")
    ap.add_argument("--mode", choices=["auto", "decode", "encode"], default="auto", help="auto/decode/encode（默认 auto）")
    ap.add_argument("--depth", type=int, default=3, help="最多迭代解码层数（默认 3）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        if bool(a.file) == (a.text is not None):
            raise ValueError("需要 --file 或 --text（二选一）")
        if a.depth < 1 or a.depth > 10:
            raise ValueError("--depth 范围 1..10")
        src = open(a.file, "r", encoding="utf-8", errors="replace").read() if a.file else a.text
    except (ValueError, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2
    if a.mode == "encode":
        res = encode_unicode(src)
        r = {"ok": True, "mode": "encode", "depth_used": 0, "input": src, "output": res, "changed": res != src}
    else:
        res, rounds = decode_iter(src, a.depth)
        r = {"ok": True, "mode": "decode", "depth_used": rounds, "input": src, "output": res,
             "changed": res != src, "rounds": rounds}
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[unicode_escape_tool] mode=%s rounds=%s changed=%s" % (r["mode"], r.get("depth_used"), r["changed"]))
        print(r["output"])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)