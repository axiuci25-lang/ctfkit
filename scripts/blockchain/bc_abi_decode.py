#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_abi_decode.py — 以太坊 ABI 解码：calldata / 返回值 → 人类可读的值（uint/int/address/bool/bytesN/string/bytes/数组）（CTFkit · 区块链原创 · 第 21 轮）

ABI 规则：每个参数占 32 字节（head）；动态类型（string/bytes/动态数组）在 head 里放相对参数区起点的偏移，
指向 tail（先 32 字节长度，再数据，按 32 字节对齐补零）。本工具按 --types 列表逐个解码：
支持 uintN / intN（N=8..256）、address、bool、bytes1..bytes32、string、bytes、静态数组 T[k]、动态数组 T[]。
如果数据长度是 32 的倍数 + 4（calldata），自动剥掉前 4 字节当函数选择器并一起报告。

用法示例：
    python scripts/blockchain/bc_abi_decode.py --types "address,uint256" --data 0xa9059cbb000000000000000000000000deadbeef000000000000000000000000000000000000000000000000000000000000000a
    python scripts/blockchain/bc_abi_decode.py --types "string" --data 0x... --json
"""
import argparse
import json
import re
import sys

UINT_RE = re.compile(r"^(u?int)(\d*)$")
BYTES_RE = re.compile(r"^bytes(\d+)$")
ELEM_RE = re.compile(r"^(.*)\[(\d*)\]$")


def parse_type(t: str):
    m = ELEM_RE.match(t)
    if m:
        return ("array", m.group(1), int(m.group(2)) if m.group(2) else None)
    if t == "address":
        return ("address",)
    if t == "bool":
        return ("bool",)
    if t == "string":
        return ("string",)
    if t == "bytes":
        return ("bytes",)
    m = UINT_RE.match(t)
    if m:
        bits = int(m.group(2)) if m.group(2) else 256
        if bits % 8 or bits < 8 or bits > 256:
            raise ValueError("非法整数位宽: %s" % t)
        return ("int" if m.group(1) == "int" else "uint", bits)
    m = BYTES_RE.match(t)
    if m:
        n = int(m.group(1))
        if not 1 <= n <= 32:
            raise ValueError("非法 bytesN: %s" % t)
        return ("fixedbytes", n)
    if t == "byte":
        return ("fixedbytes", 1)
    raise ValueError("不支持的 ABI 类型: %s" % t)


def decode_static(kind, word: bytes, raw_type: str):
    if kind[0] == "uint":
        return str(int.from_bytes(word, "big"))
    if kind[0] == "int":
        return str(int.from_bytes(word, "big", signed=True))
    if kind[0] == "address":
        return "0x" + word[12:].hex()
    if kind[0] == "bool":
        return int.from_bytes(word, "big") != 0
    if kind[0] == "fixedbytes":
        return "0x" + word[:kind[1]].hex()
    raise ValueError("不是静态类型: %s" % raw_type)


def is_dynamic(kind):
    if kind[0] in ("bytes", "string"):
        return True
    if kind[0] == "array":
        return kind[2] is None or is_dynamic(parse_type(kind[1]))
    return False


def static_size(kind) -> int:
    """静态类型在 ABI 里占的字节数（标量 32；静态数组 T[k] = k * size(T)，嵌套时按维度相乘）。"""
    if kind[0] != "array":
        return 32
    return kind[2] * static_size(parse_type(kind[1]))


def decode_one(kind, raw: bytes, head_off: int, args_base: int):
    """解一个参数。head_off：该参数 head 字的绝对位置；args_base：动态偏移的基准（顶层参数区起点=0）。
    返回 (value, next_head_off)。
    第 24 轮属性测试抓到并修正的 3 类数组语义（Solidity ABI 规范）：
      1) 固定数组 T[k] 元素是动态类型（string[2] / uint256[][2] …）：tpos 处是 k 个偏移字（相对 tpos），没有长度前缀；
      2) 嵌套静态数组（address[1][] / uint256[2][2]）：元素 striding 用 static_size(ek)，不是固定 32；
      3) 动态数组元素是静态数组（uint256[2][]）：元素在 tpos+32 起紧凑排布，步长 static_size(ek)。"""
    if not is_dynamic(kind):
        if kind[0] == "array":
            ek = parse_type(kind[1])
            n = kind[2]
            vals, off = [], head_off
            for _ in range(n):
                v, _ = decode_one(ek, raw, off, args_base)
                vals.append(v)
                off += static_size(ek)
            return vals, head_off + static_size(kind)
        word = data_slice(raw, head_off, 32)
        return decode_static(kind, word, ""), head_off + 32
    rel = int.from_bytes(data_slice(raw, head_off, 32), "big")
    tpos = args_base + rel
    if kind[0] in ("bytes", "string"):
        ln = int.from_bytes(data_slice(raw, tpos, 32), "big")
        rawbytes = data_slice(raw, tpos + 32, ln)
        if kind[0] == "string":
            return rawbytes.decode("utf-8", "replace"), head_off + 32
        return "0x" + rawbytes.hex(), head_off + 32
    elem = kind[1]; ek = parse_type(elem)
    if kind[2] is not None:
        # 固定数组 + 动态元素：tpos 处 k 个偏移字（相对 tpos），无长度前缀
        vals = []
        for i in range(kind[2]):
            v, _ = decode_one(ek, raw, tpos + i * 32, tpos)
            vals.append(v)
        return vals, head_off + 32
    # 动态数组：长度在 tpos，元素排在 tpos+32 起；动态元素是偏移字（步长 32，相对 tpos+32），静态元素紧凑排布（步长 static_size）
    n = int.from_bytes(data_slice(raw, tpos, 32), "big")
    vals, off = [], tpos + 32
    for _ in range(n):
        v, _ = decode_one(ek, raw, off, tpos + 32)
        vals.append(v)
        off += 32 if is_dynamic(ek) else static_size(ek)
    return vals, head_off + 32


def data_slice(raw: bytes, off: int, n: int) -> bytes:
    if off < 0 or off + n > len(raw):
        raise ValueError("数据越界：需要 [%d, %d)，总长 %d（检查 --types 与 --data 是否匹配）" % (off, off + n, len(raw)))
    return raw[off:off + n]


def main():
    global data_slice  # noqa
    ap = argparse.ArgumentParser(description="以太坊 ABI 解码：calldata/返回值 → 可读值（自动识别并剥掉 4 字节选择器）",
                                 epilog="示例: bc_abi_decode.py --types \"address,uint256\" --data 0xa9059cbb... --json")
    ap.add_argument("--types", required=True, help="逗号分隔的 ABI 类型：address,uint256,string,bytes32,bool,uint256[]…")
    ap.add_argument("--data", required=True, help="ABI 编码数据的 hex（可带 0x；可带 4 字节选择器）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        raw = bytes.fromhex(a.data.strip()[2:] if a.data.strip().lower().startswith("0x") else a.data.strip())
    except ValueError:
        return fail("--data 不是合法十六进制")
    types = [t.strip() for t in a.types.split(",") if t.strip()]
    if not types:
        return fail("--types 为空")
    selector = None
    if len(raw) >= 4 and len(raw) % 32 == 4:
        selector = "0x" + raw[:4].hex()
        raw = raw[4:]
    if len(raw) % 32 != 0:
        return fail("参数区长度 %d 不是 32 的倍数（去掉选择器后）" % len(raw))
    try:
        kinds = [parse_type(t) for t in types]
        values = []
        head = 0
        for t, k in zip(types, kinds):
            v, head = decode_one(k, raw, head, 0)
            values.append(v)
    except ValueError as e:
        return fail(str(e))
    log = ["[ABI 解码] %d 个参数%s" % (len(values), ("，选择器 " + selector) if selector else "")]
    for t, v in zip(types, values):
        log.append("  %-18s = %s" % (t, json.dumps(v, ensure_ascii=False) if isinstance(v, (list, str)) else v))
    payload = {"ok": True, "selector": selector, "types": types, "values": values, "words": len(raw) // 32}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())