#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_rlp.py — RLP 编解码（以太坊交易/区块/收据的底层序列化格式）（CTFkit · 区块链原创 · 第 21 轮）

RLP 规则：单字节 <0x80 原样；0~55 字节字符串 → 0x80+len 前缀；>55 字节 → 0xb7+长度字节数+len；
列表：负载 0~55 → 0xc0+len；>55 → 0xf7+长度字节数+len。
--mode encode：--data 传 JSON（嵌套数组 + 字符串；字符串以 0x 开头按 hex 字节，否则按 UTF-8 文本）→ RLP hex。
--mode decode：--hex 传 RLP 字节 → 嵌套结构（字节串输出 0x hex）。

用法示例：
    python scripts/blockchain/bc_rlp.py --mode encode --data '["cat","dog"]'
    python scripts/blockchain/bc_rlp.py --mode decode --hex c88363617483646f67 --json
"""
import argparse
import json
import sys


def rlp_encode(item) -> bytes:
    if isinstance(item, list):
        payload = b"".join(rlp_encode(x) for x in item)
        if len(payload) < 56:
            return bytes([0xC0 + len(payload)]) + payload
        lb = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
        return bytes([0xF7 + len(lb)]) + lb + payload
    if isinstance(item, str):
        item = bytes.fromhex(item[2:]) if item.lower().startswith("0x") else item.encode("utf-8")
    if isinstance(item, int):
        item = b"" if item == 0 else item.to_bytes((item.bit_length() + 7) // 8, "big")
    if len(item) == 1 and item[0] < 0x80:
        return item
    if len(item) < 56:
        return bytes([0x80 + len(item)]) + item
    lb = len(item).to_bytes((len(item).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(lb)]) + lb + item


def rlp_decode_one(data: bytes, off: int):
    if off >= len(data):
        raise ValueError("RLP 截断（偏移 %d）" % off)
    b = data[off]
    if b < 0x80:
        return data[off:off + 1], off + 1
    if b <= 0xB7:
        n = b - 0x80
        if off + 1 + n > len(data):
            raise ValueError("短字符串越界")
        return data[off + 1:off + 1 + n], off + 1 + n
    if b <= 0xBF:
        ll = b - 0xB7
        if off + 1 + ll > len(data):
            raise ValueError("长字符串长度越界")
        n = int.from_bytes(data[off + 1:off + 1 + ll], "big")
        s = off + 1 + ll
        if s + n > len(data):
            raise ValueError("长字符串内容越界")
        return data[s:s + n], s + n
    if b <= 0xF7:
        n = b - 0xC0
        end = off + 1 + n
        if end > len(data):
            raise ValueError("短列表越界")
        out, p = [], off + 1
        while p < end:
            v, p = rlp_decode_one(data, p)
            out.append(v)
        if p != end:
            raise ValueError("短列表长度不一致")
        return out, end
    ll = b - 0xF7
    n = int.from_bytes(data[off + 1:off + 1 + ll], "big")
    s = off + 1 + ll
    end = s + n
    if end > len(data):
        raise ValueError("长列表越界")
    out, p = [], s
    while p < end:
        v, p = rlp_decode_one(data, p)
        out.append(v)
    if p != end:
        raise ValueError("长列表长度不一致")
    return out, end


def to_jsonable(v):
    if isinstance(v, list):
        return [to_jsonable(x) for x in v]
    return "0x" + v.hex()


def main():
    ap = argparse.ArgumentParser(description="RLP 编解码（以太坊交易/区块底层序列化）",
                                 epilog="示例: bc_rlp.py --mode encode --data '[\"cat\",\"dog\"]' --json")
    ap.add_argument("--mode", required=True, choices=["encode", "decode"])
    ap.add_argument("--data", default="", help="encode：JSON（嵌套数组 + 字符串；0x 开头按 hex 字节）")
    ap.add_argument("--hex", default="", help="decode：RLP 十六进制")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if a.mode == "encode":
        if not a.data.strip():
            return fail("encode 需要 --data（JSON）")
        try:
            item = json.loads(a.data)
        except Exception as e:
            return fail("--data 不是合法 JSON: %s" % e)
        enc = rlp_encode(item)
        log = ["[RLP encode] %d 字节: 0x%s" % (len(enc), enc.hex())]
        print(json.dumps({"ok": True, "mode": "encode", "hex": "0x" + enc.hex(), "length": len(enc)}, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
        return 0
    if not a.hex.strip():
        return fail("decode 需要 --hex")
    try:
        raw = bytes.fromhex(a.hex[2:] if a.hex.lower().startswith("0x") else a.hex)
        val, end = rlp_decode_one(raw, 0)
    except ValueError as e:
        return fail("RLP 解析失败: %s" % e)
    trailing = len(raw) - end
    js = to_jsonable(val)
    log = ["[RLP decode] 顶层=%s，消费 %d/%d 字节%s" % ("列表" if isinstance(val, list) else "字节串", end, len(raw), ("（尾部多余 %d 字节）" % trailing) if trailing else "")]
    log.append("  结构: " + json.dumps(js, ensure_ascii=False)[:400])
    payload = {"ok": True, "mode": "decode", "value": js, "consumed": end, "trailing_bytes": trailing}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())