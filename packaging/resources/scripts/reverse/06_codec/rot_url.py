#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rot_url.py -- ROT-N 全扫 + URL 编码/转义序列还原。

用法:
    python rot_url.py "Uryyb Jbeyq"          # ROT 1~25 全打一遍
    python rot_url.py "%66%6c%61%67%7b"      # 自动识别 %XX 并解码
    python rot_url.py "\\x66\\x6c\\x61\\x67"        # 还原 \\xNN 转义
"""
import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


import re
import urllib.parse


def rot(s, n):
    out = []
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + n) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + n) % 26 + 65))
        elif "0" <= ch <= "9" and n:
            out.append(chr((ord(ch) - 48 + n) % 10 + 48))
        else:
            out.append(ch)
    return "".join(out)


def show(title, text):
    print("[%s] %s" % (title, text))


def main():
    args = _sys.argv[1:]
    if not args:
        print(__doc__)
        return
    s = " ".join(args)

    print("原始:", s, "\n")

    if re.search(r"%[0-9A-Fa-f]{2}", s):
        show("URL 解码", urllib.parse.unquote(s))
        show("URL 解码(再解一次)", urllib.parse.unquote(urllib.parse.unquote(s)))

    if re.search(r"\\x[0-9A-Fa-f]{2}", s):
        try:
            b = s.encode("latin-1", "backslashreplace").decode("unicode_escape")
            show("\\xNN 转义", b)
        except Exception:
            pass

    if re.search(r"\\u[0-9A-Fa-f]{4}", s):
        try:
            b = s.encode("latin-1", "backslashreplace").decode("unicode_escape")
            show("\\uNNNN 转义", b)
        except Exception:
            pass

    print("\n--- ROT 1~25 全扫(只打可读的) ---")
    for n in range(1, 26):
        t = rot(s, n)
        printable = sum(1 for c in t if c.isprintable())
        if printable == len(t):
            print("ROT%-2d  %s" % (n, t))


if __name__ == "__main__":
    main()
