#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""md5_extend.py — MD5 长度扩展攻击（CTFkit · Crypto 扩展原创）

场景：你知道 md5(secret + data) 的摘要、也知道 secret 的长度与 data 的内容，但不知道 secret 本身。
MD5 是 Merkle–Damgård 结构：只要拿到处理完 secret+data 后的内部状态（就是摘要本身），
就能从那个状态继续「续写」append，得到 md5(secret + data + padding + append) 而不用知道 secret。

用法：
    --hash <32位md5>      已知摘要 md5(secret + data)
    --orig-len <n>        secret + data 的总字节长度（secret 长度 + len(data)）
    --data <文本>         已知的原始数据（可为空）
    --append <文本>       要追加的内容

输出：伪造后的消息（hex + 可读形式）与新摘要。

示例：
    python scripts/crypto/md5_extend.py --hash 5d41402abc4b2a76b9719d911017c592 --orig-len 11 --data "a" --append "&admin=1"
"""
import argparse
import json
import math
import struct
import sys

_K = [int(abs(math.sin(i + 1)) * (2 ** 32)) & 0xFFFFFFFF for i in range(64)]
_S = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
_MASK = 0xFFFFFFFF


def _rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & _MASK


def md5_compress(state, block: bytes):
    """标准 MD5 单块压缩（RFC 1321）；state=[a,b,c,d]，返回新 state（不回加前的寄存器）。"""
    a, b, c, d = state
    m = struct.unpack("<16I", block)
    aa, bb, cc, dd = a, b, c, d
    for i in range(64):
        if i < 16:
            f = (b & c) | ((~b & _MASK) & d)
            g = i
        elif i < 32:
            f = (d & b) | ((~d & _MASK) & c)
            g = (5 * i + 1) % 16
        elif i < 48:
            f = b ^ c ^ d
            g = (3 * i + 5) % 16
        else:
            f = c ^ (b | (~d & _MASK))
            g = (7 * i) % 16
        f = (f + a + _K[i] + m[g]) & _MASK
        a, d, c = d, c, b
        b = (b + _rotl(f, _S[i])) & _MASK
    return [(aa + a) & _MASK, (bb + b) & _MASK, (cc + c) & _MASK, (dd + d) & _MASK]


def _padding(length: int) -> bytes:
    """MD5 的 0x80 + 0x00... + 原始比特长度(小端 u64)，使总长成为 64 的倍数。"""
    zeros = (55 - length) % 64
    return b"\x80" + b"\x00" * zeros + struct.pack("<Q", (length * 8) & 0xFFFFFFFFFFFFFFFF)


def md5_extend(old_hash_hex: str, orig_len: int, append: bytes):
    """返回 (glue_bytes, forged_message_suffix, new_hash_hex)。伪造消息 = data + glue + append。"""
    h = bytes.fromhex(old_hash_hex.strip())
    if len(h) != 16:
        raise ValueError("hash 必须是 32 位十六进制 MD5")
    state = list(struct.unpack("<4I", h))
    glue = _padding(orig_len)
    # 摘要状态 = 已处理完「secret+data+glue」这一整块（orig_len + len(glue) 是 64 的倍数）。
    # 所以继续喂给压缩函数的是 append + 新总长的尾部填充（这两段拼起来也正好是 64 的倍数）。
    total = orig_len + len(glue) + len(append)
    tail = _padding(total)
    blob = append + tail
    assert (len(blob)) % 64 == 0, len(blob)
    for i in range(0, len(blob), 64):
        state = md5_compress(state, blob[i:i + 64])
    return glue, struct.pack("<4I", *state).hex()


def main():
    ap = argparse.ArgumentParser(description="MD5 长度扩展攻击：从 md5(secret+data) 推出 md5(secret+data+glue+append)",
                                 epilog="示例: md5_extend.py --hash <32hex> --orig-len 20 --data \"user=a\" --append \"&admin=1\"")
    ap.add_argument("--hash", required=True, help="已知的 md5(secret + data)，32 位十六进制")
    ap.add_argument("--orig-len", type=int, required=True, help="secret + data 的总长度（字节）")
    ap.add_argument("--data", default="", help="已知的原始数据 data（不含 secret）")
    ap.add_argument("--append", required=True, help="要追加的文本")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    data = a.data.encode("utf-8")
    append = a.append.encode("utf-8")
    if a.orig_len < len(data):
        msg = "--orig-len(%d) 不能小于 len(data)(%d)" % (a.orig_len, len(data))
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        glue, new_hash = md5_extend(a.hash, a.orig_len, append)
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False) if a.json else "[!] %s" % e)
        return 2
    forged = data + glue + append
    lines = [
        "[新摘要] %s" % new_hash,
        "[glue 填充] %d 字节：%s" % (len(glue), glue.hex()),
        "[伪造消息] data + glue + append = %d 字节" % len(forged),
        "[伪造消息 hex] %s" % forged.hex(),
        "[说明] 服务端比较的是 md5(secret + data + glue + append)：数据里带了非打印字节，发包要用 hex/原始字节；secret 长度必须猜对。",
    ]
    payload = {"ok": True, "new_hash": new_hash, "glue_hex": glue.hex(), "forged_hex": forged.hex(), "forged_len": len(forged)}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())