#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""unicode_extract.py -- 抽中文/Unicode 字符串(GBK 与 UTF-16LE 两种编码)。

很多国产软件、CTF 题面、报错信息是中文,直接用 strings 全变问号。
这个脚本把两种编码都扫一遍。

用法:
    python unicode_extract.py 样本.exe
    python unicode_extract.py 样本.exe -n 4 --enc gbk
    python unicode_extract.py 样本.exe --enc utf16le
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import sys

# 常见汉字/全角标点/日文假名的码点范围
RANGES = [
    (0x4E00, 0x9FFF),  # 中日韩统一表意文字(基本区)
    (0x3400, 0x4DBF),  # 扩展 A
    (0x3000, 0x303F),  # 中文标点
    (0xFF00, 0xFFEF),  # 全角字符
    (0x3040, 0x30FF),  # 日文假名
]


def is_cjk(ch):
    o = ord(ch)
    for a, b in RANGES:
        if a <= o <= b:
            return True
    return False


def is_good(ch):
    return is_cjk(ch) or (ch.isascii() and ch.isprintable())


def scan(data, enc, minlen):
    """按给定编码逐单元解码,收集连续"像文字"的片段。"""
    step = 2 if enc.startswith("utf-16") else 1
    out = []
    for phase in range(step):
        i = phase
        cur = []
        start = 0
        n = len(data)
        while i + step <= n:
            unit = data[i:i + step]
            try:
                ch = unit.decode(enc)
            except UnicodeDecodeError:
                ch = ""
            if ch and len(ch) == 1 and is_good(ch):
                if not cur:
                    start = i
                cur.append(ch)
            else:
                if len(cur) >= minlen:
                    out.append((start, "".join(cur)))
                cur = []
            i += step
        if len(cur) >= minlen:
            out.append((start, "".join(cur)))
    return out


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    path = args[0]
    minlen = 3
    encs = ["gbk", "utf-16-le"]
    if "-n" in args:
        minlen = int(args[args.index("-n") + 1])
    if "--enc" in args:
        v = args[args.index("--enc") + 1]
        encs = ["utf-16-le"] if v == "utf16le" else [v]

    data = open(path, "rb").read()
    allrows = []
    for enc in encs:
        for off, s in scan(data, enc, minlen):
            # 过滤纯 ASCII 片段:那是 strings 的活,这里只要含非 ASCII 的
            if any(ord(c) > 127 for c in s):
                allrows.append((off, enc, s))

    allrows.sort()
    seen = set()
    for off, enc, s in allrows:
        key = (s, enc)
        if key in seen:
            continue
        seen.add(key)
        print("[%-9s] 0x%08X  %s" % (enc, off, s))
    print("\n---- 共 %d 条 ----" % len(seen))


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
