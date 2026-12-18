#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_keccak.py — 以太坊 Keccak-256：哈希 / 4 字节函数选择器 / 32 字节事件 topic（纯 Python 实现，非 NIST SHA3）（CTFkit · 区块链原创 · 第 21 轮）

以太坊用的是原始 Keccak-256（padding 域 0x01，不是 NIST SHA3-256 的 0x06，两者结果完全不同！）。
区块链题三件套：keccak256(data) 算哈希；函数选择器 = keccak256("transfer(address,uint256)") 前 4 字节；
事件 topic0 = keccak256("Transfer(address,address,uint256)")。全部本工具现算，不依赖 web3/pycryptodome。

用法示例：
    python scripts/blockchain/bc_keccak.py --text "transfer(address,uint256)" --selector
    python scripts/blockchain/bc_keccak.py --hex 0x1234 --json
"""
import argparse
import json
import sys

M = 0xFFFFFFFFFFFFFFFF
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def rotl(x, n):
    return ((x << n) | (x >> (64 - n))) & M if n else x


def keccak_f(a):
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(a[x + 5 * y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]) & M
        a[0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    m = bytearray(data)
    m.append(0x01)
    while len(m) % rate:
        m.append(0)
    m[-1] |= 0x80
    state = [0] * 25
    for off in range(0, len(m), rate):
        block = m[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        keccak_f(state)
    out = b"".join(state[i].to_bytes(8, "little") for i in range(4))
    return out[:32]


def main():
    ap = argparse.ArgumentParser(description="以太坊 Keccak-256 哈希 / 4 字节选择器 / 32 字节 topic（纯 Python）",
                                 epilog="示例: bc_keccak.py --text \"transfer(address,uint256)\" --selector --json")
    ap.add_argument("--text", default=None, help="按 UTF-8 文本计算（允许空串 \"\"）")
    ap.add_argument("--hex", default=None, help="按十六进制字节计算（可带 0x）")
    ap.add_argument("--selector", action="store_true", help="附带输出前 4 字节函数选择器")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if a.text is None and a.hex is None:
        return fail("需要 --text 或 --hex")
    if a.hex is not None:
        try:
            data = bytes.fromhex(a.hex[2:] if a.hex.lower().startswith("0x") else a.hex)
        except ValueError:
            return fail("--hex 不是合法十六进制")
    else:
        data = a.text.encode("utf-8")
    h = keccak256(data)
    sel = h[:4]
    log = ["[Keccak-256] 0x%s" % h.hex()]
    if a.selector:
        log.append("  函数选择器（前 4 字节）: 0x%s（uint32 0x%08x）" % (sel.hex(), int.from_bytes(sel, "big")))
    payload = {"ok": True, "keccak256": "0x" + h.hex(), "hex_no_prefix": h.hex(),
               "selector": ("0x" + sel.hex()) if a.selector else None,
               "selector_int": ("0x%08x" % int.from_bytes(sel, "big")) if a.selector else None}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())