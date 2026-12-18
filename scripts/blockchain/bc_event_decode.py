#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_event_decode.py — 事件日志解码：topics（topic0 签名 + indexed 参数）+ data（非 indexed 参数）→ 可读值（CTFkit · 区块链 原创 · 第 22 轮）

以太坊 log：topics[0] = 事件签名 keccak；topics[1..3] = indexed 参数（每个 32 字节，address/bool/uint 右对齐，bytes32 原样）；
data = 非 indexed 参数的 ABI 静态编码（每 32 字节一个 word）。
本工具静态解码：--indexed-types（对应 topics[1:]）与 --data-types（对应 data 里的各 word），支持 uintN/intN/address/bool/bytesN。

用法示例：
    python scripts/blockchain/bc_event_decode.py --topics "0xddf2..3b3ef,0x000..111,0x000..222" --indexed-types "address,address" --data "0x000..07b" --data-types "uint256" --json
"""
import argparse
import json
import sys

INT_TYPES = ("uint", "int")


def parse_type(t: str):
    t = t.strip()
    if t == "address":
        return ("address",)
    if t == "bool":
        return ("bool",)
    if t in ("bytes32", "bytes"):
        return ("bytesN", 32)
    if t.startswith("bytes") and t[5:].isdigit() and 1 <= int(t[5:]) <= 32:
        return ("bytesN", int(t[5:]))
    if t in ("uint", "uint256"):
        return ("uint", 256)
    if t in ("int", "int256"):
        return ("int", 256)
    if t.startswith("uint") and t[4:].isdigit():
        return ("uint", int(t[4:]))
    if t.startswith("int") and t[3:].isdigit():
        return ("int", int(t[3:]))
    raise ValueError("不支持的日志类型: %s" % t)


def decode_word(tp, w: bytes):
    k = tp[0]
    if k == "address":
        return "0x" + w[12:].hex()
    if k == "bool":
        return w != b"\x00" * 32
    if k == "uint":
        return str(int.from_bytes(w, "big"))
    if k == "int":
        n = int.from_bytes(w, "big")
        return str(n - (1 << 256) if n >= (1 << 255) else n)
    if k == "bytesN":
        return "0x" + w[:tp[1]].hex()
    raise ValueError("bad")


def hexbytes(s: str, what: str) -> bytes:
    t = s.strip()
    if t.lower().startswith("0x"):
        t = t[2:]
    try:
        return bytes.fromhex(t)
    except ValueError:
        raise ValueError("%s 不是合法 hex" % what)


def main():
    ap = argparse.ArgumentParser(description="事件日志解码：topics + indexed-types / data + data-types → 可读值",
                                 epilog="示例: bc_event_decode.py --topics 0x..,0x.. --indexed-types address --data 0x.. --data-types uint256 --json")
    ap.add_argument("--topics", required=True, help="逗号分隔的 topics（第一个是 topic0 事件签名）")
    ap.add_argument("--indexed-types", default="", help="对应 topics[1:] 的类型，逗号分隔（如 address,address）")
    ap.add_argument("--data", default="", help="log data（hex，可空）")
    ap.add_argument("--data-types", default="", help="data 里非 indexed 参数类型，逗号分隔（如 uint256）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        topics = [hexbytes(t, "topics") for t in a.topics.split(",") if t.strip()]
        if not topics:
            return fail("--topics 不能为空")
        for i, t in enumerate(topics):
            if len(t) != 32:
                return fail("topics[%d] 必须 32 字节，给了 %d" % (i, len(t)))
        itypes = [parse_type(x) for x in a.indexed_types.split(",") if x.strip()]
        if len(itypes) != len(topics) - 1:
            return fail("indexed-types 有 %d 个，但 topics[1:] 有 %d 个" % (len(itypes), len(topics) - 1))
        indexed = [decode_word(tp, topics[i + 1]) for i, tp in enumerate(itypes)]
        dtypes = [parse_type(x) for x in a.data_types.split(",") if x.strip()]
        data = hexbytes(a.data, "data") if a.data.strip() else b""
        if len(data) < 32 * len(dtypes):
            return fail("data 只有 %d 字节，不够 %d 个 32 字节 word" % (len(data), len(dtypes)))
        if len(data) > 32 * len(dtypes) and dtypes:
            return fail("data 有 %d 字节，超过 %d 个 word（动态类型暂不支持）" % (len(data), len(dtypes)))
        values = [decode_word(tp, data[i * 32:(i + 1) * 32]) for i, tp in enumerate(dtypes)]
    except ValueError as e:
        return fail(str(e))
    out = {"ok": True, "topic0": "0x" + topics[0].hex(), "topic_count": len(topics), "indexed": indexed, "data_values": values}
    log = ["[Event Log] topic0 = 0x%s" % topics[0].hex()]
    if itypes:
        log.append("  indexed: %s" % ", ".join("%s=%s" % (t[0], v) for t, v in zip(itypes, indexed)))
    if dtypes:
        log.append("  data: %s" % ", ".join("%s=%s" % (t[0], v) for t, v in zip(dtypes, values)))
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())