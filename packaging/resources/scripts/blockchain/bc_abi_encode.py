#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_abi_encode.py — Solidity ABI 编码：types + values(JSON) → 32 字节 head/tail 编码，可与 --selector 拼 calldata（CTFkit · 区块链 原创 · 第 22 轮）

支持：uintN / intN / address / bool / bytesN / bytes / string / 静态数组 T[k] / 动态数组 T[]（含嵌套动态元素）。
规则与 bc_abi_decode 互逆：动态类型（string/bytes/T[]/含动态元素的 T[k]）在 head 放相对参数区起点的 32 字节 offset，尾部 = len(元素个数或字节数) + 数据。
--selector 传函数签名（如 "transfer(address,uint256)"）时把 keccak256 前 4 字节作为选择器前缀。

用法示例：
    python scripts/blockchain/bc_abi_encode.py --types "address,uint256" --values '["0x000000000000000000000000000000000000dEaD", 10]' --selector "transfer(address,uint256)" --json
    python scripts/blockchain/bc_abi_encode.py --types "string,uint256[]" --values '["hi", [1,2]]'
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bc_keccak import keccak256  # 同目录复用


class AbiError(Exception):
    pass


def parse_type(t: str):
    t = t.strip()
    m = re.match(r"^(.*)\[(\d*)\]$", t)
    if m:
        inner = parse_type(m.group(1))
        return ("array", inner, int(m.group(2)) if m.group(2) else None)
    if t == "address":
        return ("address",)
    if t == "bool":
        return ("bool",)
    if t == "string":
        return ("string",)
    if t == "bytes":
        return ("bytes",)
    if t == "function":
        return ("bytesN", 24)
    m = re.match(r"^(u?int)(\d+)$", t)
    if m:
        n = int(m.group(2))
        if n < 8 or n > 256 or n % 8:
            raise AbiError("非法整数位宽: %s" % t)
        return (m.group(1), n)
    m = re.match(r"^bytes(\d+)$", t)
    if m:
        n = int(m.group(1))
        if n < 1 or n > 32:
            raise AbiError("非法 bytesN: %s" % t)
        return ("bytesN", n)
    raise AbiError("不支持的 ABI 类型: %s" % t)


def is_dynamic(tp) -> bool:
    k = tp[0]
    if k in ("string", "bytes"):
        return True
    if k == "array":
        return tp[2] is None or is_dynamic(tp[1])
    return False


def to_int(v, what):
    if isinstance(v, bool) or v is None:
        raise AbiError("%s 需要整数" % what)
    if isinstance(v, int):
        return v
    try:
        return int(str(v), 0)
    except ValueError:
        raise AbiError("%s 不是整数: %r" % (what, v))


def bytes_of(v, what):
    if isinstance(v, str):
        s = v[2:] if v.startswith(("0x", "0X")) else v
        try:
            return bytes.fromhex(s)
        except ValueError:
            raise AbiError("%s 不是合法 hex: %r" % (what, v))
    raise AbiError("%s 需要 hex 字符串" % what)


def enc_static(tp, v) -> bytes:
    k = tp[0]
    if k == "uint":
        n = to_int(v, "uint")
        if not (0 <= n < (1 << tp[1])):
            raise AbiError("uint%d 越界: %s" % (tp[1], v))
        return n.to_bytes(32, "big")
    if k == "int":
        n = to_int(v, "int")
        if not (-(1 << (tp[1] - 1)) <= n < (1 << (tp[1] - 1))):
            raise AbiError("int%d 越界: %s" % (tp[1], v))
        return (n % (1 << 256)).to_bytes(32, "big")
    if k == "address":
        b = bytes_of(v, "address")
        if len(b) != 20:
            raise AbiError("address 需要 20 字节: %r" % v)
        return b"\x00" * 12 + b
    if k == "bool":
        if isinstance(v, str):
            v = v.lower() in ("1", "true")
        if not isinstance(v, bool) and v not in (0, 1):
            raise AbiError("bool 值非法: %r" % v)
        return (1 if v else 0).to_bytes(32, "big")
    if k == "bytesN":
        b = bytes_of(v, "bytes%d" % tp[1])
        if len(b) > tp[1]:
            raise AbiError("bytes%d 超长: %d 字节" % (tp[1], len(b)))
        return b.ljust(32, b"\x00")
    if k == "array" and tp[2] is not None and not is_dynamic(tp):
        vals = v if isinstance(v, list) else None
        if vals is None or len(vals) != tp[2]:
            raise AbiError("静态数组 %s 需要 %d 个元素" % (tp, tp[2]))
        return b"".join(enc_static(tp[1], x) for x in vals)
    raise AbiError("内部错误: enc_static(%r)" % (tp,))


def enc_value(tp, v) -> bytes:
    """返回该值完整编码（动态类型 = len + 数据，偏移由 encode_args 负责）。"""
    k = tp[0]
    if k == "string":
        if not isinstance(v, str):
            raise AbiError("string 需要字符串")
        b = v.encode("utf-8")
        return len(b).to_bytes(32, "big") + b + b"\x00" * ((32 - len(b) % 32) % 32)
    if k == "bytes":
        b = bytes_of(v, "bytes")
        return len(b).to_bytes(32, "big") + b + b"\x00" * ((32 - len(b) % 32) % 32)
    if k == "array":
        if not isinstance(v, list):
            raise AbiError("数组类型需要 JSON 列表")
        if tp[2] is None:
            return len(v).to_bytes(32, "big") + encode_args([tp[1]] * len(v), v)
        if len(v) != tp[2]:
            raise AbiError("固定数组需要 %d 个元素，给了 %d" % (tp[2], len(v)))
        return encode_args([tp[1]] * len(v), v)
    return enc_static(tp, v)


def static_size(tp) -> int:
    """静态类型在 ABI 头部占的字节数：标量 32；静态数组 T[k] 占 k * size(T)（第 24 轮属性测试发现的 bug）。"""
    if tp[0] != "array":
        return 32
    return tp[2] * static_size(tp[1])


def encode_args(types, values) -> bytes:
    if len(types) != len(values):
        raise AbiError("types 与 values 个数不一致: %d vs %d" % (len(types), len(values)))
    # head 区大小 = 每个参数的 head 宽度之和：动态参数占一个偏移字 32；静态标量 32；静态数组 T[k] 占 static_size（k 个字）
    head_size = sum(32 if is_dynamic(tp) else static_size(tp) for tp in types)
    heads, tails = [], b""
    for tp, v in zip(types, values):
        if is_dynamic(tp):
            heads.append((head_size + len(tails)).to_bytes(32, "big"))
            tails += enc_value(tp, v)
        else:
            heads.append(enc_static(tp, v))
    return b"".join(heads) + tails


def main():
    ap = argparse.ArgumentParser(description="Solidity ABI 编码：types + values(JSON) → head/tail 编码（可拼 --selector 选择器）",
                                 epilog="示例: bc_abi_encode.py --types 'address,uint256' --values '[\"0x00..dead\", 10]' --json")
    ap.add_argument("--types", required=True, help='逗号分隔类型，如 "address,uint256,string"')
    ap.add_argument("--values", required=True, help='JSON 数组值，如 \'["0x00..dead","10","hi"]\'')
    ap.add_argument("--selector", default="", help="函数签名（如 transfer(address,uint256)）→ 前缀 4 字节选择器")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        types = [parse_type(x) for x in a.types.split(",") if x.strip()]
        vals = json.loads(a.values)
        if not isinstance(vals, list):
            raise AbiError("--values 必须是 JSON 数组")
        body = encode_args(types, vals)
    except (AbiError, json.JSONDecodeError) as e:
        return fail(str(e))
    sel = None
    if a.selector.strip():
        sel = "0x" + keccak256(a.selector.strip().encode()).hex()[:8]
        body = keccak256(a.selector.strip().encode())[:4] + body
    log = ["[ABI 编码] types=%s → %d 字节" % (a.types, len(body))]
    if sel:
        log.append("  selector(%s) = %s" % (a.selector.strip(), sel))
    log.append("  hex = 0x" + body.hex())
    payload = {"ok": True, "selector": sel, "selector_signature": a.selector.strip() or None, "hex": "0x" + body.hex(), "length": len(body)}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())