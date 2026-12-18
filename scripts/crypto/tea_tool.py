#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tea_tool.py — TEA / XTEA 分组密码 ECB 加解密（32 位字、128 位密钥、默认 32 轮）（CTFkit · 密码学原创 · 第 20 轮）

逆向题里最常见的「自制加密」就是 TEA/XTEA：delta=0x9E3779B9、16 字节密钥（4 个 u32 小端）、每块 8 字节（2 个 u32 小端）。
本工具用纯 Python 实现 TEA 与 XTEA 的 32 轮 ECB 加密/解密，输入密钥与数据都是 hex，多块自动按 8 字节分块循环。

用法示例：
    python scripts/crypto/tea_tool.py --algo tea --mode encrypt --key 000102030405060708090a0b0c0d0e0f --data 3132333435363738
    python scripts/crypto/tea_tool.py --algo xtea --mode decrypt --key <hex> --data <hex> --json
"""
import argparse
import json
import struct
import sys

M = 0xFFFFFFFF
DELTA = 0x9E3779B9


def key_words(key: bytes):
    if len(key) != 16:
        raise ValueError("密钥必须 16 字节（128 位）")
    return struct.unpack("<4I", key)


def tea_enc_block(v0, v1, k, rounds):
    s = 0
    for _ in range(rounds):
        s = (s + DELTA) & M
        v0 = (v0 + (((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1]))) & M
        v1 = (v1 + (((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3]))) & M
    return v0, v1


def tea_dec_block(v0, v1, k, rounds):
    s = (DELTA * rounds) & M
    for _ in range(rounds):
        v1 = (v1 - (((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3]))) & M
        v0 = (v0 - (((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1]))) & M
        s = (s - DELTA) & M
    return v0, v1


def xtea_enc_block(v0, v1, k, rounds):
    s = 0
    for _ in range(rounds):
        v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & M
        s = (s + DELTA) & M
        v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & M
    return v0, v1


def xtea_dec_block(v0, v1, k, rounds):
    s = (DELTA * rounds) & M
    for _ in range(rounds):
        v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & M
        s = (s - DELTA) & M
        v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & M
    return v0, v1


def main():
    ap = argparse.ArgumentParser(description="TEA / XTEA 分组密码 ECB 加解密（16 字节密钥、8 字节分块、hex 输入输出）",
                                 epilog="示例: tea_tool.py --algo xtea --mode encrypt --key 000102030405060708090a0b0c0d0e0f --data 3132333435363738 --json")
    ap.add_argument("--algo", default="tea", choices=["tea", "xtea"])
    ap.add_argument("--mode", required=True, choices=["encrypt", "decrypt"])
    ap.add_argument("--key", required=True, help="密钥（16 字节 hex，32 个 hex 字符）")
    ap.add_argument("--data", required=True, help="数据（hex，长度是 8 字节的倍数）")
    ap.add_argument("--rounds", type=int, default=32, help="轮数（默认 32）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        key = bytes.fromhex(a.key.replace(" ", ""))
        data = bytes.fromhex(a.data.replace(" ", ""))
    except ValueError:
        return fail("--key / --data 要是 hex")
    if len(key) != 16:
        return fail("密钥必须 16 字节（32 个 hex 字符），收到 %d 字节" % len(key))
    if not data or len(data) % 8 != 0:
        return fail("数据长度要是 8 字节的倍数（收到 %d 字节）" % len(data))
    if a.rounds < 1 or a.rounds > 256:
        return fail("--rounds 合法范围 1..256")
    k = key_words(key)
    out = bytearray()
    for i in range(0, len(data), 8):
        v0, v1 = struct.unpack("<2I", data[i:i + 8])
        if a.algo == "tea":
            v0, v1 = (tea_enc_block if a.mode == "encrypt" else tea_dec_block)(v0, v1, k, a.rounds)
        else:
            v0, v1 = (xtea_enc_block if a.mode == "encrypt" else xtea_dec_block)(v0, v1, k, a.rounds)
        out += struct.pack("<2I", v0, v1)
    res_hex = out.hex()
    try:
        txt = bytes(out).decode("utf-8")
        printable = all(32 <= ord(ch) < 127 or ch in "\r\n\t" for ch in txt)
    except UnicodeDecodeError:
        txt, printable = "", False
    log = ["[%s %s] %d 块 · %d 轮 · 结果 hex: %s" % (a.algo.upper(), a.mode, len(data) // 8, a.rounds, res_hex)]
    if printable:
        log.append("  结果文本: %r" % txt)
    payload = {"ok": True, "algo": a.algo, "mode": a.mode, "rounds": a.rounds, "result_hex": res_hex,
               "result_text": txt if printable else None}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())