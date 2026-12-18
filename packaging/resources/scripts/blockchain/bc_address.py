#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_address.py — 以太坊地址工具：EIP-55 混合大小写校验和 + 私钥 → 公钥 → 地址推导（纯 Python secp256k1）（CTFkit · 区块链原创 · 第 21 轮）

- --address 0x...：校验 EIP-55 校验和（全小写/全大写视为未加校验和；混合大小写则必须与 keccak256(小写地址) 的大小写规则一致）
- --checksum 0x...：把任意地址转成 EIP-55 校验和格式
- --private-key 64 位 hex：secp256k1 标量乘 G 得公钥 (x,y)，address = keccak256(x||y)[-20:]（再 EIP-55）

用法示例：
    python scripts/blockchain/bc_address.py --address 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed
    python scripts/blockchain/bc_address.py --private-key 0000000000000000000000000000000000000000000000000000000000000001 --json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bc_keccak import keccak256  # 同目录复用纯 Python Keccak

P = 2 ** 256 - 2 ** 32 - 977
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * pow(2 * y1 % P, -1, P) % P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % P, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def ec_mul(k, point=(GX, GY)):
    res = None
    addend = point
    while k:
        if k & 1:
            res = ec_add(res, addend)
        addend = ec_add(addend, addend)
        k >>= 1
    return res


def eip55(addr40: str) -> str:
    low = addr40.lower()
    h = keccak256(low.encode()).hex()
    out = ""
    for i, ch in enumerate(low):
        out += ch.upper() if ch in "abcdef" and int(h[i], 16) >= 8 else ch
    return "0x" + out


def main():
    ap = argparse.ArgumentParser(description="以太坊地址工具：EIP-55 校验和校验/生成 + 私钥→公钥→地址推导（纯 Python）",
                                 epilog="示例: bc_address.py --private-key 00..01 --json")
    ap.add_argument("--address", default="", help="校验 EIP-55 校验和（0x 开头的 40 hex）")
    ap.add_argument("--checksum", default="", help="把地址转成 EIP-55 校验和格式")
    ap.add_argument("--private-key", default="", help="私钥（64 hex，可带 0x）→ 公钥与地址")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not a.address and not a.checksum and not a.private_key:
        return fail("需要 --address / --checksum / --private-key 之一")
    out, log = {"ok": True}, []

    def parse_addr(s: str):
        t = s.strip()
        body = t[2:] if t.lower().startswith("0x") else t
        if len(body) != 40 or any(c not in "0123456789abcdefABCDEF" for c in body):
            raise ValueError("地址要是 40 位 hex（20 字节）")
        return body

    if a.address:
        try:
            body = parse_addr(a.address)
        except ValueError as e:
            return fail(str(e))
        good = eip55(body)
        has_mixed = any(c.islower() for c in body if c.isalpha()) and any(c.isupper() for c in body if c.isalpha())
        valid = (body == good[2:]) if has_mixed else True
        if not has_mixed:
            log.append("[地址校验] 全小写/全大写 → 未使用 EIP-55 校验和（规范形式应为 %s）" % good)
        else:
            log.append("[地址校验] %s → %s" % (a.address, "✅ EIP-55 校验和正确" if valid else "❌ 校验和不对（规范形式应为 %s）" % good))
        out.update({"input": a.address, "checksum_address": good, "valid": valid, "mixed_case": has_mixed})
    if a.checksum:
        try:
            body = parse_addr(a.checksum)
        except ValueError as e:
            return fail(str(e))
        good = eip55(body)
        out["checksum_address"] = good
        log.append("[EIP-55] %s → %s" % (a.checksum, good))
    if a.private_key:
        pk = a.private_key.strip()
        if pk.lower().startswith("0x"):
            pk = pk[2:]
        if len(pk) != 64 or any(c not in "0123456789abcdefABCDEF" for c in pk):
            return fail("--private-key 要是 64 位 hex")
        k = int(pk, 16)
        if k == 0 or k >= P:
            return fail("私钥超出 secp256k1 合法范围 (1..n-1)")
        x, y = ec_mul(k)
        pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
        addr_hex = keccak256(pub)[-20:].hex()
        cs = eip55(addr_hex)
        out.update({"public_key": "0x" + pub.hex(), "address_lower": "0x" + addr_hex, "address": cs})
        log.append("[私钥→地址] 公钥(未压缩)=0x%s…" % pub.hex()[:68])
        log.append("  地址 = %s" % cs)
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())