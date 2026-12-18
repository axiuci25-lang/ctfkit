#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_ecdsa_tool.py — secp256k1 ECDSA 三合一：签发（确定性 k）/ 验签 / 从 (r,s,v)+hash 恢复公钥与地址（CTFkit · 区块链 原创 · 第 22 轮）

- sign：--private-key + --hash（32 字节 hex）；不给 --k 时用 k = keccak256(priv||hash) mod (n-1) + 1（可复现，便于测试）；s 做 low-s 规范化并同步翻转 v。
- verify：--pubkey（04||X||Y 130 hex）或 --address + --hash --r --s → 返回 valid。
- recover：--hash --r --s --v（27..30）→ 解出公钥与地址（ecrecover 同一套数学）。
纯 Python 椭圆曲线运算（复用 bc_address.ec_mul / ec_add 与 bc_keccak）。

用法示例：
    python scripts/blockchain/bc_ecdsa_tool.py --mode sign --private-key 00..01 --hash 0x<64hex> --json
    python scripts/blockchain/bc_ecdsa_tool.py --mode verify --pubkey 04.. --hash 0x.. --r 0x.. --s 0x..
    python scripts/blockchain/bc_ecdsa_tool.py --mode recover --hash 0x.. --r 0x.. --s 0x.. --v 27
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bc_keccak import keccak256
from bc_address import P, GX, GY, ec_add, ec_mul, eip55

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (GX, GY)


class EcdsaError(Exception):
    pass


def h2i(s: str, what: str) -> int:
    s = s.strip()
    try:
        v = int(s, 16) if s.lower().startswith("0x") else int(s, 16)
    except ValueError:
        raise EcdsaError("%s 不是合法 hex: %r" % (what, s))
    return v


def parse_priv(s: str) -> int:
    d = h2i(s, "private-key")
    if not (1 <= d < N):
        raise EcdsaError("私钥必须在 [1, n-1]")
    return d


def parse_hash(s: str) -> bytes:
    t = s.strip()
    if t.lower().startswith("0x"):
        t = t[2:]
    try:
        b = bytes.fromhex(t)
    except ValueError:
        raise EcdsaError("hash 不是合法 hex")
    if len(b) != 32:
        raise EcdsaError("hash 必须 32 字节（64 hex），给了 %d 字节" % len(b))
    return b


def pub_from_priv(d: int):
    pt = ec_mul(d, G)
    return pt


def pub_hex(pt) -> str:
    return "04" + "%064x%064x" % (pt[0], pt[1])


def address_of_pub(pt) -> str:
    return eip55(keccak256(pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big"))[12:].hex())


def parse_pub(s: str, address: str = ""):
    t = s.strip()
    if t.lower().startswith("0x"):
        t = t[2:]
    if t:
        if len(t) == 128:
            t = "04" + t
        if len(t) != 130 or t[:2] not in ("04", "02", "03"):
            raise EcdsaError("pubkey 需要 04||X||Y（130 hex）或压缩 02/03（66 hex）")
        x = int(t[2:66], 16)
        if t[:2] == "04":
            y = int(t[66:130], 16)
        else:
            y2 = (pow(x, 3, P) + 7) % P
            y = pow(y2, (P + 1) // 4, P)
            if (y % 2) != (int(t[:2], 16) & 1):
                y = P - y
        if (y * y - x * x * x - 7) % P != 0:
            raise EcdsaError("公钥点不在 secp256k1 曲线上")
        return (x, y)
    if address.strip():
        a = address.strip().lower().replace("0x", "")
        if len(a) != 40:
            raise EcdsaError("address 需要 40 hex")
        return ("address", a)
    raise EcdsaError("verify 需要 --pubkey 或 --address")


def do_sign(d: int, z: bytes, k_in: int = 0):
    zz = int.from_bytes(z, "big")
    k = k_in
    if k == 0:
        k = int.from_bytes(keccak256(d.to_bytes(32, "big") + z), "big") % (N - 1) + 1
    if not (1 <= k < N):
        raise EcdsaError("k 必须在 [1, n-1]")
    R = ec_mul(k, G)
    r = R[0] % N
    if r == 0:
        raise EcdsaError("r=0（换 k 重试）")
    s = (pow(k, -1, N) * (zz + r * d)) % N
    if s == 0:
        raise EcdsaError("s=0（换 k 重试）")
    recid = (R[1] & 1) | (2 if R[0] >= N else 0)
    if s > N // 2:
        s = N - s
        recid ^= 1
    v = 27 + recid
    return r, s, v, recid


def do_verify(Q, z: bytes, r: int, s: int) -> bool:
    if not (1 <= r < N and 1 <= s < N):
        return False
    zz = int.from_bytes(z, "big")
    w = pow(s, -1, N)
    u1 = (zz * w) % N
    u2 = (r * w) % N
    pt = ec_add(ec_mul(u1, G), ec_mul(u2, Q))
    if pt is None:
        return False
    return (pt[0] % N) == r


def do_recover(z: bytes, r: int, s: int, v: int):
    if not (1 <= r < N and 1 <= s < N):
        raise EcdsaError("r/s 必须在 [1, n-1]")
    recid = v - 27 if 27 <= v <= 30 else v
    if not (0 <= recid <= 3):
        raise EcdsaError("v 应为 27..30（或 recid 0..3）")
    x = r + (recid // 2) * N
    if x >= P:
        raise EcdsaError("recid 对应的 x 超出域")
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if (y % 2) != (recid & 1):
        y = P - y
    R = (x, y)
    if (y * y - x * x * x - 7) % P != 0:
        raise EcdsaError("R 不在曲线上")
    zz = int.from_bytes(z, "big")
    rinv = pow(r, -1, N)
    Q = ec_mul(rinv, ec_add(ec_mul(s, R), ec_mul((-zz) % N, G)))
    if Q is None:
        raise EcdsaError("恢复出无穷远点")
    return Q


def main():
    ap = argparse.ArgumentParser(description="secp256k1 ECDSA：sign / verify / recover（纯 Python）",
                                 epilog="示例: bc_ecdsa_tool.py --mode sign --private-key 00..01 --hash 0x.. --json")
    ap.add_argument("--mode", required=True, choices=["sign", "verify", "recover"])
    ap.add_argument("--private-key", default="", help="sign 用私钥（64 hex）")
    ap.add_argument("--hash", required=True, help="消息哈希（32 字节 hex）")
    ap.add_argument("--k", default="", help="sign 可选：手动指定 nonce k（16 进制/十进制），默认确定性派生")
    ap.add_argument("--pubkey", default="", help="verify 用：04||X||Y 或压缩公钥")
    ap.add_argument("--address", default="", help="verify 用：改按地址校验")
    ap.add_argument("--r", default="", help="签名 r")
    ap.add_argument("--s", default="", help="签名 s")
    ap.add_argument("--v", default="", help="恢复 id：27..30 或 recid 0..3")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        z = parse_hash(a.hash)
    except EcdsaError as e:
        return fail(str(e))
    try:
        if a.mode == "sign":
            if not a.private_key.strip():
                return fail("sign 需要 --private-key")
            d = parse_priv(a.private_key)
            k_in = 0
            if a.k.strip():
                k_in = h2i(a.k, "k") if a.k.strip().lower().startswith("0x") else int(a.k)
            r, s, v, recid = do_sign(d, z, k_in)
            pt = pub_from_priv(d)
            out = {"ok": True, "mode": "sign", "r": "0x%064x" % r, "s": "0x%064x" % s, "v": v, "recid": recid,
                   "public_key": pub_hex(pt), "address": address_of_pub(pt), "low_s": s <= N // 2}
            log = ["[ECDSA sign] r=0x%064x" % r, "  s=0x%064x  v=%d (recid=%d)" % (s, v, recid), "  pubkey=%s" % out["public_key"], "  address=%s" % out["address"]]
        elif a.mode == "verify":
            if not a.r.strip() or not a.s.strip():
                return fail("verify 需要 --r 与 --s")
            r = h2i(a.r, "r"); s = h2i(a.s, "s")
            if a.pubkey.strip():
                Q = parse_pub(a.pubkey)
                valid = do_verify(Q, z, r, s)
                out = {"ok": True, "mode": "verify", "valid": valid, "address": address_of_pub(Q)}
            else:
                key = parse_pub("", a.address)
                if key[0] != "address":
                    return fail("verify 需要 --pubkey 或 --address")
                valid = None
                out = {"ok": True, "mode": "verify", "valid": None, "address": "0x" + key[1],
                       "note": "只知道地址无法验签（需要公钥）；请用 --pubkey，或用 recover 模式从签名恢复公钥再比对地址"}
            log = ["[ECDSA verify] valid=%s  address=%s" % (out["valid"], out["address"])]
        else:
            if not (a.r.strip() and a.s.strip() and a.v.strip()):
                return fail("recover 需要 --r --s --v")
            r = h2i(a.r, "r"); s = h2i(a.s, "s"); v = int(a.v.strip(), 16) if a.v.strip().lower().startswith("0x") else int(a.v.strip())
            Q = do_recover(z, r, s, v)
            out = {"ok": True, "mode": "recover", "public_key": pub_hex(Q), "address": address_of_pub(Q), "recid": v - 27 if 27 <= v <= 30 else v}
            log = ["[ECDSA recover] pubkey=%s" % out["public_key"], "  address=%s" % out["address"]]
    except EcdsaError as e:
        return fail(str(e))
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())