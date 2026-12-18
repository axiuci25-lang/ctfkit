#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""strings_scan.py -- 自己实现 strings:同时提取 ASCII 和 UTF-16 字符串,带文件偏移。

用法:
    python strings_scan.py 样本.exe
    python strings_scan.py 样本.exe -n 6              # 最短 6 个字符
    python strings_scan.py 样本.exe --utf16           # 同时抽宽字符(Windows 程序必备)
    python strings_scan.py 样本.exe --grep http       # 只看含 http 的行
    python strings_scan.py 样本.exe -o out.txt        # 存成文件
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import sys


def ascii_strings(data, minlen):
    """连续的可打印 ASCII(含制表符)算一个字符串。返回 [(偏移, 字符串)]。"""
    out = []
    buf = bytearray()
    start = 0
    for i, c in enumerate(data):
        if 32 <= c < 127 or c == 9:
            if not buf:
                start = i
            buf.append(c)
        else:
            if len(buf) >= minlen:
                out.append((start, buf.decode("latin-1")))
            buf = bytearray()
    if len(buf) >= minlen:
        out.append((start, buf.decode("latin-1")))
    return out


def utf16_strings(data, minlen):
    """UTF-16LE:可打印 ASCII 字符后面紧跟一个 0x00 字节。

    Windows 程序里的字符串几乎全是这种"宽字符",直接跑 strings 是看不到的。
    """
    out = []
    n = len(data)
    i = 0
    while i + 1 < n:
        j = i
        chars = []
        while j + 1 < n and 32 <= data[j] < 127 and data[j + 1] == 0:
            chars.append(chr(data[j]))
            j += 2
        if len(chars) >= minlen:
            out.append((i, "".join(chars)))
            i = j
        else:
            i += 1
    return out


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    path = args[0]
    minlen = 4
    want_utf16 = False
    grep = None
    outp = None
    i = 1
    while i < len(args):
        a = args[i]
        if a == "-n" and i + 1 < len(args):
            minlen = int(args[i + 1]); i += 2
        elif a == "--utf16":
            want_utf16 = True; i += 1
        elif a == "--grep" and i + 1 < len(args):
            grep = args[i + 1].lower(); i += 2
        elif a == "-o" and i + 1 < len(args):
            outp = args[i + 1]; i += 2
        else:
            i += 1

    data = open(path, "rb").read()
    rows = ascii_strings(data, minlen)
    if want_utf16:
        rows += [(off, "[UTF16] " + s) for off, s in utf16_strings(data, minlen)]
    rows.sort(key=lambda r: r[0])

    lines = []
    for off, s in rows:
        if grep and grep not in s.lower():
            continue
        lines.append("0x%08X  %s" % (off, s))

    text = "\n".join(lines)
    if outp:
        open(outp, "wb").write(text.encode("utf-8"))
        print("已写入 %s, 共 %d 条" % (outp, len(lines)))
    else:
        print(text if lines else "(没有匹配的字符串)")
        print("\n---- 共 %d 条 ----" % len(lines))


if __name__ == "__main__":
    main()
