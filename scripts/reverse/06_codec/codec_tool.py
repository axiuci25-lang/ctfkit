#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""codec_tool.py -- 编码自动识别:把一段字符串用各种编码解一遍,按"像不像人话"打分。

用法:
    python codec_tool.py "aGVsbG8gd29ybGQ="
    python codec_tool.py --file 数据.txt
    python codec_tool.py --hex 48656c6c6f
"""
import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


import base64
import binascii
import codecs
import urllib.parse

CANDIDATES = []


def score(s):
    """给解码结果打分:可打印字符越多、含中文越多、含常见英文词越多,分越高。"""
    if not s:
        return -999
    good = 0
    for ch in s:
        if 0x4E00 <= ord(ch) <= 0x9FFF or 0x3000 <= ord(ch) <= 0x303F:
            good += 3
        elif ch.isprintable() and ch.isascii():
            good += 1
        elif ch in "\r\n\t":
            good += 1
        else:
            good -= 8
    low = s.lower()
    for w in ("flag", "ctf", "http", "the ", "password", "key", "user", "error"):
        if w in low:
            good += 10
    return good / max(len(s), 1)


def try_add(name, data):
    """data 是 bytes 或 str,统一转成字符串后入库。"""
    if isinstance(data, bytes):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("latin-1")
    else:
        text = data
    CANDIDATES.append((score(text), name, text))


def decode_all(raw):
    b = raw.encode("utf-8", "surrogateescape")
    s = raw

    # 十六进制
    try:
        try_add("hex->bytes", bytes.fromhex(s.strip().replace(" ", "")))
    except ValueError:
        pass
    # base 家族
    for name, fn in (("base64", base64.b64decode), ("base32", base64.b32decode),
                     ("base16", base64.b16decode), ("base85", base64.b85decode),
                     ("a85", base64.a85decode)):
        try:
            try_add(name, fn(s.strip().encode(), validate=False))
        except Exception:
            pass
    # base64url
    try:
        t = s.strip().replace("-", "+").replace("_", "/")
        t += "=" * (-len(t) % 4)
        try_add("base64url", base64.b64decode(t))
    except Exception:
        pass
    # URL 编码
    if "%" in s:
        try_add("url-decode", urllib.parse.unquote(s))
    # 反转
    try_add("reverse", s[::-1])
    # ROT13 只针对字母
    try_add("rot13", codecs.encode(s, "rot13"))
    # 常见 mojibake 修复:把已经错解成 latin-1 的中文还原
    try:
        try_add("utf8-as-gbk", s.encode("latin-1", "ignore").decode("gbk", "ignore"))
    except Exception:
        pass
    try:
        try_add("utf8-as-utf8", s.encode("latin-1", "ignore").decode("utf-8", "ignore"))
    except Exception:
        pass


def main():
    args = _sys.argv[1:]
    if not args:
        print(__doc__)
        return
    if args[0] == "--file":
        raw = open(args[1], "rb").read().decode("utf-8", "replace").strip()
    elif args[0] == "--hex":
        raw = bytes.fromhex(args[1].replace(" ", "")).decode("latin-1")
    else:
        raw = " ".join(args)

    decode_all(raw)
    CANDIDATES.sort(key=lambda x: -x[0])
    print("原始输入: %s\n" % raw[:120])
    print("%-12s %6s  %s" % ("方式", "得分", "结果"))
    print("-" * 78)
    seen = set()
    for sc, name, text in CANDIDATES:
        if text in seen:
            continue
        seen.add(text)
        show = text if len(text) < 100 else text[:100] + "..."
        show = show.replace("\n", "\\n").replace("\r", "\\r")
        print("%-12s %6.2f  %s" % (name, sc, show))
    print("\n提示: 得分最高的通常就是正确解。如果全是负分,说明输入不是文本编码,可能是加密数据。")


if __name__ == "__main__":
    main()
