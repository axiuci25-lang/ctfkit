#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sha256_extend.py — SHA-256 长度扩展攻击（CTFkit · crypto 原创）

给定 SHA-256(secret || data) 的摘要、secret 长度与要追加的数据，计算
SHA-256(secret || data || glue || append) 的摘要并输出 glue 字节；纯标准库实现
SHA-256 压缩函数，不依赖外部库。
"""
import argparse
import json
import struct
import sys

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]


def ror(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def sha256_compress(state, block):
    w = list(struct.unpack(">16I", block)) + [0] * 48
    for i in range(16, 64):
        s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
        ch = (e & f) ^ ((~e) & g) & 0xFFFFFFFF
        temp1 = (h + S1 + ch + K[i] + w[i]) & 0xFFFFFFFF
        S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (S0 + maj) & 0xFFFFFFFF
        h, g, f, e, d, c, b, a = g, f, e, (d + temp1) & 0xFFFFFFFF, c, b, a, (temp1 + temp2) & 0xFFFFFFFF
    return [(x + y) & 0xFFFFFFFF for x, y in zip(state, [a, b, c, d, e, f, g, h])]


def padding(total_bytes):
    bit_len = total_bytes * 8
    pad = b"\x80" + b"\x00" * ((56 - (total_bytes + 1) % 64) % 64) + struct.pack(">Q", bit_len)
    return pad


def extend(hash_hex, orig_len, append_bytes):
    h = bytes.fromhex(hash_hex)
    if len(h) != 32:
        raise ValueError("hash 必须是 64 位 hex（32 字节）")
    state = list(struct.unpack(">8I", h))
    glue = padding(orig_len)  # 原消息 secret||data 的 padding
    new_total = orig_len + len(glue) + len(append_bytes)
    msg = append_bytes + padding(new_total)
    assert len(msg) % 64 == 0
    for i in range(0, len(msg), 64):
        state = sha256_compress(state, msg[i:i + 64])
    new_hash = "".join("%08x" % x for x in state)
    return new_hash, glue


def main():
    ap = argparse.ArgumentParser(description="SHA-256 长度扩展攻击")
    ap.add_argument("--hash", required=True, help="原摘要 SHA-256（64 位 hex）")
    ap.add_argument("--orig-len", required=True, type=int, help="原消息总长度（secret + data 的字节数）")
    ap.add_argument("--append", default="", help="要追加的文本（UTF-8）")
    ap.add_argument("--append-hex", help="要追加的字节（hex，与 --append 二选一）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        if a.orig_len < 0:
            raise ValueError("--orig-len 必须 >= 0")
        h = a.hash.strip().lower()
        if len(h) != 64:
            raise ValueError("--hash 必须是 64 位 hex")
        int(h, 16)
        if a.append_hex is not None:
            t = "".join(a.append_hex.split()).replace("0x", "")
            if len(t) % 2:
                raise ValueError("--append-hex 长度必须为偶数")
            app = bytes.fromhex(t)
        else:
            app = a.append.encode("utf-8")
    except ValueError as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2
    new_hash, glue = extend(h, a.orig_len, app)
    r = {"ok": True, "orig_hash": h, "orig_len": a.orig_len, "append_hex": app.hex(),
         "append_len": len(app), "glue_hex": glue.hex(), "glue_len": len(glue),
         "new_len": a.orig_len + len(glue) + len(app), "new_hash": new_hash,
         "forged_suffix_hex": (glue + app).hex()}
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[sha256_extend] orig_len=%d glue_len=%d append_len=%d" % (a.orig_len, len(glue), len(app)))
        print("  new_hash=%s" % new_hash)
        print("  glue=%s" % glue.hex())
        print("  suffix=%s" % r["forged_suffix_hex"])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)