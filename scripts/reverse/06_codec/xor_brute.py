#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""xor_brute.py -- 单字节 XOR 爆破 + 多字节密钥(给定已知明文)求解。

单字节 XOR 是最常见的入门加密:每个字节都 ^ 同一个 key。

用法:
    python xor_brute.py 密文.bin                      # 爆破 256 个 key
    python xor_brute.py 密文.bin --top 10
    python xor_brute.py 密文.bin --known "flag{"      # 已知明文前缀,直接求密钥
"""
import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


import string

ENGLISH = b"etaoin shrdlucmfwypvbgkjqxz"
PRINTABLE = set(bytes(string.printable, "ascii"))


def score(data):
    """英文/可打印度打分。"""
    if not data:
        return -999
    s = 0
    for c in data:
        if c in PRINTABLE and c not in (0x0B, 0x0C):
            s += 1
        if c in b"etaoin shrdlu":
            s += 2
        if c >= 0x80:
            s -= 3
    # 中文 UTF-8 三字节序列的粗判:0xE4~0xE9 开头比例高则加分
    try:
        data.decode("utf-8")
        s += len(data) // 4
    except UnicodeDecodeError:
        pass
    return s / len(data)


def xor(data, key):
    return bytes(b ^ key for b in data)


def main():
    args = _sys.argv[1:]
    if not args:
        print(__doc__)
        return
    path = args[0]
    data = open(path, "rb").read()
    topn = 8
    known = None
    if "--top" in args:
        topn = int(args[args.index("--top") + 1])
    if "--known" in args:
        known = args[args.index("--known") + 1].encode()

    if known:
        print("已知明文:", known)
        ks = [data[i] ^ known[i] for i in range(min(len(known), len(data)))]
        print("推导出的密钥字节:", " ".join("%02x" % k for k in ks))
        keylen = len(known)
        out = bytes(data[i] ^ ks[i % keylen] for i in range(len(data)))
        print("\n--- 解出的前 400 字节 ---")
        print(out[:400].decode("utf-8", "replace"))
        return

    rows = []
    for k in range(256):
        out = xor(data, k)
        rows.append((score(out), k, out))
    rows.sort(key=lambda r: -r[0])
    print("密文: %s (%d 字节)\n" % (path, len(data)))
    for sc, k, out in rows[:topn]:
        preview = out[:64].decode("utf-8", "replace").replace("\n", " ")
        print("key=0x%02X (%3d)  得分 %6.2f  %s" % (k, k, sc, preview))
    print("\n提示: 得分远高于其它的那个 key 基本就是答案。")
    print("      如果都不像,试试 06_codec/codec_tool.py 或者改看多字节密钥(用 --known)。")


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
