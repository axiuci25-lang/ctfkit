#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_bip39_bip32.py — 助记词 → BIP39 种子 → BIP32 派生私钥 → 以太坊地址（CTFkit · 区块链 原创 · 第 22 轮）

纯 Python（hashlib/hmac 标准库）：
  BIP39：seed = PBKDF2-HMAC-SHA512(mnemonic, "mnemonic"+passphrase, 2048 轮, 64 字节)（注意：只算种子，不校验词表/校验和）
  BIP32：master = HMAC-SHA512("Bitcoin seed", seed) → IL=私钥 / IR=链码；
         子密钥：hardened（i>=2^31）data = 0x00||priv||ser32(i)，非 hardened data = compressed_pub||ser32(i)；
         child_priv = (IL + parent_priv) mod n，child_cc = IR。
  路径如 "m/44'/60'/0'/0/0"（' 或 h 表示 hardened）。
最后用 secp256k1 从私钥导出压缩公钥与以太坊地址（EIP-55）。

用法示例：
    python scripts/blockchain/bc_bip39_bip32.py --mnemonic "abandon abandon ... about" --passphrase TREZOR --path "m/44'/60'/0'/0/0" --json
"""
import argparse
import hashlib
import hmac
import json
import os
import sys
import unicodedata

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bc_keccak import keccak256
from bc_address import P, GX, GY, ec_mul, eip55

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


class BipError(Exception):
    pass


def bip39_seed(mnemonic: str, passphrase: str) -> bytes:
    m = unicodedata.normalize("NFKD", " ".join(mnemonic.split())).encode("utf-8")
    salt = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", m, salt, 2048, 64)


def master_from_seed(seed: bytes):
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    il, ir = int.from_bytes(I[:32], "big"), I[32:]
    if not (1 <= il < N):
        raise BipError("master 私钥非法（seed 太怪）")
    return il, ir


def compressed_pub(priv: int) -> bytes:
    pt = ec_mul(priv, (GX, GY))
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def ckd_priv(priv: int, cc: bytes, index: int):
    if index >= 0x80000000:
        data = b"\x00" + priv.to_bytes(32, "big") + index.to_bytes(4, "big")
    else:
        data = compressed_pub(priv) + index.to_bytes(4, "big")
    I = hmac.new(cc, data, hashlib.sha512).digest()
    il, ir = int.from_bytes(I[:32], "big"), I[32:]
    child = (il + priv) % N
    if il >= N or child == 0:
        raise BipError("派生子密钥非法（请换下一个 index）")
    return child, ir


def parse_path(path: str):
    parts = path.strip().split("/")
    if not parts or parts[0] not in ("m", "M"):
        raise BipError("路径必须以 m/ 开头，如 m/44'/60'/0'/0/0")
    out = []
    for p in parts[1:]:
        if p == "":
            continue
        hard = p.endswith("'") or p.endswith("h") or p.endswith("H")
        num = p[:-1] if hard else p
        if not num.isdigit():
            raise BipError("路径段不是数字: %r" % p)
        i = int(num)
        if i >= 0x80000000:
            raise BipError("路径段超出 2^31: %r" % p)
        out.append(i + (0x80000000 if hard else 0))
    return out


def address_of_priv(priv: int) -> str:
    pt = ec_mul(priv, (GX, GY))
    return eip55(keccak256(pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big"))[12:].hex())


def main():
    ap = argparse.ArgumentParser(description="BIP39 助记词 → 种子 → BIP32 路径派生私钥 → 以太坊地址（纯 Python）",
                                 epilog="示例: bc_bip39_bip32.py --mnemonic \"abandon ... about\" --passphrase TREZOR --path \"m/44'/60'/0'/0/0\" --json")
    ap.add_argument("--mnemonic", required=True, help="助记词（空格分隔；不校验词表，只算种子）")
    ap.add_argument("--passphrase", default="", help="BIP39 密码短语（可为空）")
    ap.add_argument("--path", default="m/44'/60'/0'/0/0", help="BIP32 派生路径（默认以太坊标准路径）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    words = a.mnemonic.split()
    if len(words) not in (12, 15, 18, 21, 24):
        return fail("助记词词数应为 12/15/18/21/24，当前 %d" % len(words))
    try:
        seed = bip39_seed(a.mnemonic, a.passphrase)
        priv, cc = master_from_seed(seed)
        master_priv, master_cc = priv, cc
        for idx in parse_path(a.path):
            priv, cc = ckd_priv(priv, cc, idx)
    except BipError as e:
        return fail(str(e))
    addr = address_of_priv(priv)
    out = {"ok": True, "word_count": len(words), "seed": seed.hex(), "master_private_key": "%064x" % master_priv,
           "master_chain_code": master_cc.hex(), "path": a.path, "private_key": "%064x" % priv,
           "public_key": compressed_pub(priv).hex(), "address": addr}
    log = ["[BIP39/BIP32] %d 词助记词，passphrase=%r，路径 %s" % (len(words), a.passphrase, a.path)]
    log.append("  seed        = %s" % seed.hex())
    log.append("  master priv = %064x" % master_priv)
    log.append("  derived priv= %064x" % priv)
    log.append("  address     = %s" % addr)
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())