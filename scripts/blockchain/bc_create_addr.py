#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_create_addr.py — 合约地址推导：CREATE（keccak(rlp([deployer, nonce]))）/ CREATE2（keccak(0xff||deployer||salt||keccak(initcode))）（CTFkit · 区块链 原创 · 第 22 轮）

- CREATE:  address = keccak256(rlp_encode([deployer20, nonce]))[12:]
- CREATE2: address = keccak256(0xff || deployer20 || salt32 || keccak256(init_code))[12:]
  init_code 可给 hex（--init-code），或直接给哈希（--init-code-hash）省得传长字节码。
输出 EIP-55 校验和地址与小写地址。

用法示例：
    python scripts/blockchain/bc_create_addr.py --mode create2 --deployer 0x0000000000000000000000000000000000000000 --salt 0x00..00 --init-code 0x00 --json
    python scripts/blockchain/bc_create_addr.py --mode create --deployer 0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0 --nonce 0 --json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bc_keccak import keccak256
from bc_address import eip55
from bc_rlp import rlp_encode


class CreateError(Exception):
    pass


def hexbytes(s: str, what: str) -> bytes:
    t = s.strip()
    if t.lower().startswith("0x"):
        t = t[2:]
    try:
        return bytes.fromhex(t)
    except ValueError:
        raise CreateError("%s 不是合法 hex" % what)


def main():
    ap = argparse.ArgumentParser(description="合约地址推导：CREATE（deployer+nonce）/ CREATE2（deployer+salt+initcode）",
                                 epilog="示例: bc_create_addr.py --mode create2 --deployer 0x00..00 --salt 0x00..00 --init-code 0x00 --json")
    ap.add_argument("--mode", required=True, choices=["create", "create2"])
    ap.add_argument("--deployer", required=True, help="部署者/工厂合约地址（20 字节 hex）")
    ap.add_argument("--nonce", default="0", help="create 用：部署者 nonce（默认 0）")
    ap.add_argument("--salt", default="", help="create2 用：32 字节 salt（hex）")
    ap.add_argument("--init-code", default="", help="create2 用：初始化字节码（hex，可带 0x）")
    ap.add_argument("--init-code-hash", default="", help="create2 用：直接给 keccak256(init_code)（32 字节 hex）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        dep = hexbytes(a.deployer, "deployer")
        if len(dep) != 20:
            raise CreateError("deployer 必须是 20 字节地址")
        if a.mode == "create":
            try:
                nonce = int(a.nonce, 0)
            except ValueError:
                raise CreateError("nonce 不是整数")
            if nonce < 0:
                raise CreateError("nonce 不能为负")
            nb = b"" if nonce == 0 else nonce.to_bytes((nonce.bit_length() + 7) // 8, "big")
            pre = rlp_encode([dep, nb])
            h = keccak256(pre)
            kind = "CREATE"
            extra = {"nonce": nonce, "rlp": "0x" + pre.hex()}
        else:
            if not a.salt.strip():
                return fail("create2 需要 --salt")
            salt = hexbytes(a.salt, "salt")
            if len(salt) != 32:
                raise CreateError("salt 必须 32 字节（64 hex）")
            if a.init_code_hash.strip():
                ich = hexbytes(a.init_code_hash, "init-code-hash")
                if len(ich) != 32:
                    raise CreateError("init-code-hash 必须 32 字节")
                extra = {"init_code_hash": "0x" + ich.hex(), "init_code_source": "init-code-hash"}
            elif a.init_code.strip():
                ic = hexbytes(a.init_code, "init-code")
                ich = keccak256(ic)
                extra = {"init_code_hash": "0x" + ich.hex(), "init_code_source": "init-code"}
            else:
                return fail("create2 需要 --init-code 或 --init-code-hash")
            pre = b"\xff" + dep + salt + ich
            h = keccak256(pre)
            kind = "CREATE2"
            extra["preimage"] = "0x" + pre.hex()
    except CreateError as e:
        return fail(str(e))
    addr40 = h[12:].hex()
    out = {"ok": True, "mode": kind, "address": eip55(addr40), "address_lower": "0x" + addr40, "hash": "0x" + h.hex(), "deployer": "0x" + dep.hex()}
    out.update(extra)
    log = ["[%s 地址] %s" % (kind, out["address"]), "  小写: %s" % out["address_lower"], "  keccak: %s" % out["hash"]]
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())