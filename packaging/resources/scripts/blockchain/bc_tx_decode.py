#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_tx_decode.py — 以太坊原始交易解码：legacy 与 EIP-1559（type 2）的 RLP 字段拆解 + 交易哈希（CTFkit · 区块链原创 · 第 21 轮）

--raw 传签好名的原始交易 hex：legacy 交易是 9 字段 RLP 列表 [nonce, gasPrice, gasLimit, to, value, data, v, r, s]；
EIP-1559 交易以 type 字节 0x02 开头再跟 12 字段 RLP 列表 [chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
gasLimit, to, value, data, accessList, yParity, r, s]。解码出全部字段（整数同时给十进制与 hex）、data 长度与函数选择器，
并给出 tx_hash = keccak256(raw)。RLP 解码复用同目录 bc_rlp。

用法示例：
    python scripts/blockchain/bc_tx_decode.py --raw 0xf86c...
    python scripts/blockchain/bc_tx_decode.py --raw 0x02f8... --json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bc_rlp import rlp_decode_one  # noqa: E402
from bc_keccak import keccak256  # noqa: E402

LEGACY_FIELDS = ["nonce", "gasPrice", "gasLimit", "to", "value", "data", "v", "r", "s"]
EIP1559_FIELDS = ["chainId", "nonce", "maxPriorityFeePerGas", "maxFeePerGas", "gasLimit", "to", "value", "data", "accessList", "yParity", "r", "s"]
INT_FIELDS = {"nonce", "gasPrice", "gasLimit", "value", "v", "r", "s", "chainId", "maxPriorityFeePerGas", "maxFeePerGas", "yParity"}


def fmt_field(name, v):
    if isinstance(v, list):
        return v  # accessList 原样（已是可 JSON 的嵌套）
    if name == "to":
        return "0x" + v.hex() if v else ""
    if name == "data":
        return {"data": "0x" + v.hex(), "length": len(v), "selector": ("0x" + v[:4].hex()) if len(v) >= 4 else None}
    if name in INT_FIELDS:
        n = int.from_bytes(v, "big") if v else 0
        return {"dec": str(n), "hex": hex(n)}
    return "0x" + v.hex()


def main():
    ap = argparse.ArgumentParser(description="以太坊原始交易解码：legacy / EIP-1559 RLP 字段 + tx_hash",
                                 epilog="示例: bc_tx_decode.py --raw 0xf86c... --json")
    ap.add_argument("--raw", required=True, help="原始交易 hex（可带 0x）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    raw_s = a.raw.strip()
    if raw_s.lower().startswith("0x"):
        raw_s = raw_s[2:]
    try:
        raw = bytes.fromhex(raw_s)
    except ValueError:
        return fail("--raw 不是合法十六进制")
    if len(raw) < 3:
        return fail("数据太短")
    if raw[0] == 0x02:
        tx_type, body = "eip1559", raw[1:]
        names = EIP1559_FIELDS
    elif raw[0] >= 0xC0:
        tx_type, body = "legacy", raw
        names = LEGACY_FIELDS
    else:
        return fail("未知交易类型（首字节 0x%02x；legacy 应以 0xc0+ 开头，EIP-1559 以 0x02 开头）" % raw[0])
    try:
        items, end = rlp_decode_one(body, 0)
    except ValueError as e:
        return fail("RLP 解析失败: %s" % e)
    if not isinstance(items, list):
        return fail("交易 RLP 顶层不是列表")
    if len(items) != len(names):
        return fail("%s 交易应有 %d 个字段，实际 %d 个（检查类型字节或字段数）" % (tx_type, len(names), len(items)))
    fields = {n: fmt_field(n, v) for n, v in zip(names, items)}
    tx_hash = keccak256(raw).hex()
    log = ["[交易解码] 类型=%s tx_hash=0x%s（%d 字节）" % (tx_type, tx_hash, len(raw))]
    for n in names:
        f = fields[n]
        if isinstance(f, dict) and "dec" in f:
            log.append("  %-20s = %s (0x%s)" % (n, f["dec"], f["hex"][2:]))
        elif isinstance(f, dict) and "data" in f:
            log.append("  %-20s len=%d selector=%s" % (n, f["length"], f["selector"] or "-"))
        else:
            log.append("  %-20s = %s" % (n, json.dumps(f, ensure_ascii=False) if isinstance(f, (list, dict)) else f))
    payload = {"ok": True, "tx_type": tx_type, "tx_hash": "0x" + tx_hash, "size": len(raw), "fields": fields}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())