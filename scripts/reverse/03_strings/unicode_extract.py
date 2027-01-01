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


def normalize_enc(value):
    """把常见编码别名归一到 codecs 名称；both 表示 GBK + UTF-16LE 都扫。"""
    v = (value or "").strip().lower().replace("_", "-")
    if v in ("", "both", "all"):
        return ["gbk", "utf-16-le"]
    if v in ("utf16", "utf16le", "utf-16", "utf-16-le", "utf-16le"):
        return ["utf-16-le"]
    if v in ("utf16be", "utf-16-be", "utf-16be"):
        return ["utf-16-be"]
    return [v]


def scan(data, enc, minlen):
    """按给定编码逐字符解码,收集连续"像文字"的片段（GBK/UTF-8 多字节按实际长度消费）。"""
    step = 2 if enc.replace("_", "-").lower().startswith("utf-16") else 1
    out = []
    for phase in range(step):
        i = phase
        cur = []
        start = 0
        n = len(data)
        while i + step <= n:
            ch = ""
            consumed = 1
            if step == 2:
                unit = data[i:i + 2]
                consumed = 2
                try:
                    u = unit.decode(enc)
                    if len(u) == 1:
                        ch = u
                except UnicodeDecodeError:
                    # UTF-16 代理对（emoji / 非 BMP 汉字）占 4 字节；不能按 1 字节跳过，
                    # 否则会破坏 2 字节对齐，导致后续中文整段丢失。
                    if i + 4 <= n:
                        try:
                            pair = data[i:i + 4].decode(enc)
                        except UnicodeDecodeError:
                            pair = ""
                        if len(pair) == 1:
                            ch = pair
                            consumed = 4
            else:
                for ln in (1, 2, 3, 4):
                    if i + ln > n:
                        break
                    try:
                        u = data[i:i + ln].decode(enc)
                    except UnicodeDecodeError:
                        continue
                    if len(u) == 1:
                        ch = u
                        consumed = ln
                        break
            if ch and is_good(ch):
                if not cur:
                    start = i
                cur.append(ch)
            else:
                if len(cur) >= minlen:
                    out.append((start, "".join(cur)))
                cur = []
            i += consumed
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
        idx = args.index("-n")
        if idx + 1 >= len(args):
            print(__doc__)
            return
        raw_minlen = args[idx + 1]
        try:
            minlen = int(raw_minlen)
        except ValueError:
            print("[!] -n 需要正整数，收到: %s" % raw_minlen)
            raise SystemExit(2)
        if minlen < 1:
            print("[!] -n 需要正整数，收到: %s" % raw_minlen)
            raise SystemExit(2)
    if "--enc" in args:
        idx = args.index("--enc")
        if idx + 1 >= len(args):
            print(__doc__)
            return
        encs = normalize_enc(args[idx + 1])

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
