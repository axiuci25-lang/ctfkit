#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_ecdsa_nonce_reuse.py — ECDSA nonce 重用攻击：两条签名共用同一个 k → 解出 k 与私钥 d（CTFkit · 区块链 原创 · 第 22 轮）

已知两条用同一随机数 k 的 ECDSA 签名 (r, s1, z1)、(r, s2, z2)（r 相同是关键特征，比如 PS3 事件）：
  k = (z1 - z2) * (s1 - s2)^-1  mod n
  d = (s1 * k - z1) * r^-1      mod n
本工具据此恢复 k、私钥 d、地址，并用两条签名回代校验一致性。secp256k1 曲线参数同 bc_address。

用法示例：
    python scripts/blockchain/bc_ecdsa_nonce_reuse.py --r 0x.. --s1 0x.. --s2 0x.. --z1 0x.. --z2 0x.. --json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bc_keccak import keccak256
from bc_address import ec_mul, eip55

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


class ReuseError(Exception):
    pass


def h2i(s: str, what: str) -> int:
    t = s.strip()
    if t.lower().startswith("0x"):
        t = t[2:]
    try:
        return int(t, 16)
    except ValueError:
        raise ReuseError("%s 不是合法 hex: %r" % (what, s))


def main():
    ap = argparse.ArgumentParser(description="ECDSA nonce 重用攻击：两条同 r 签名 → 恢复 k 与私钥 d",
                                 epilog="示例: bc_ecdsa_nonce_reuse.py --r 0x.. --s1 0x.. --s2 0x.. --z1 0x.. --z2 0x.. --json")
    ap.add_argument("--r", required=True)
    ap.add_argument("--s1", required=True)
    ap.add_argument("--s2", required=True)
    ap.add_argument("--z1", required=True, help="第一条签名的消息哈希（hex）")
    ap.add_argument("--z2", required=True, help="第二条签名的消息哈希（hex）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        r, s1, s2, z1, z2 = (h2i(x, n) % N for x, n in ((a.r, "r"), (a.s1, "s1"), (a.s2, "s2"), (a.z1, "z1"), (a.z2, "z2")))
    except ReuseError as e:
        return fail(str(e))
    if r == 0 or s1 == 0 or s2 == 0:
        return fail("r/s 不能为 0")
    if s1 == s2:
        return fail("s1 == s2：两条签名相同（或 z1 == z2 且同 k），无法解出 k")
    k = ((z1 - z2) % N) * pow((s1 - s2) % N, -1, N) % N
    if k == 0:
        return fail("解出 k = 0，数据不一致")
    d = ((s1 * k - z1) % N) * pow(r, -1, N) % N
    if not (1 <= d < N):
        return fail("解出私钥 d 超出范围（输入数据可能不是同 k 签名）")
    pt = ec_mul(d)
    addr = eip55(keccak256(pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big"))[12:].hex())
    # 回代：两条签名 s = k^-1 (z + r d) mod n 是否都成立
    ok1 = (pow(k, -1, N) * ((z1 + r * d) % N)) % N == s1
    ok2 = (pow(k, -1, N) * ((z2 + r * d) % N)) % N == s2
    consistent = bool(ok1 and ok2)
    out = {"ok": True, "k": "0x%064x" % k, "private_key": "0x%064x" % d, "private_key_int": str(d),
           "address": addr, "consistent": consistent}
    log = ["[nonce 重用攻击] k = 0x%064x" % k, "  d = 0x%064x" % d, "  address = %s" % addr, "  回代校验: %s" % ("两条签名均成立 ✓" if consistent else "不一致 ✗（输入可能有误）")]
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())