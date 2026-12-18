#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_storage_layout.py — Solidity 存储布局计算：变量 → slot/字节偏移 + mapping / 动态数组 槽计算（CTFkit · 区块链原创 · 第 21 轮）

EVM 存储是 2^256 个 32 字节槽：
  - 小类型（uint8…uint248、bool、address、bytesN）按声明顺序在槽内打包（每槽 32 字节，放不下就换新槽）；
  - uint256 / bytes32 / string / bytes / mapping / T[] 各独占一个槽；
  - mapping(K=>V) 的 slot = keccak256(pad32(key) . pad32(slot))；动态数组 T[] 元素 i 的 slot = keccak256(pad32(slot)) + i*stride。
--vars 按 Solidity 声明顺序写（分号分隔）；--mapping "balance=0x…" / --array "arr=2" 可现算具体槽号（key 支持 hex 或十进制）。

用法示例：
    python scripts/blockchain/bc_storage_layout.py --vars "uint256 a; address owner; bool paused; uint8 level; mapping(address=>uint256) balance; uint256[] arr" --mapping "balance=0x0000000000000000000000000000000000001111" --array "arr=2"
    python scripts/blockchain/bc_storage_layout.py --vars "address owner; bool paused" --json
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bc_keccak import keccak256  # noqa: E402

INT_RE = re.compile(r"^(u?int)(\d*)$")
BYTES_RE = re.compile(r"^bytes(\d+)$")
MAPPING_RE = re.compile(r"^mapping\s*\((.+?)\s*=>\s*(.+)\)$")
ARRAY_RE = re.compile(r"^(.+)\[(\d*)\]$")


def elem_size(t: str):
    """返回 (占多少字节, 是否独占整槽). 需要拆槽的复杂类型返回 None. """
    t = t.strip()
    if t == "address":
        return 20
    if t == "bool":
        return 1
    m = INT_RE.match(t)
    if m:
        bits = int(m.group(2)) if m.group(2) else 256
        return bits // 8
    m = BYTES_RE.match(t)
    if m:
        return int(m.group(1))
    if t in ("bytes32",):
        return 32
    return None


def main():
    ap = argparse.ArgumentParser(description="Solidity 存储布局：变量 slot/偏移（含打包）+ mapping/动态数组 槽计算",
                                 epilog="示例: bc_storage_layout.py --vars \"uint256 a; address owner; bool paused\" --json")
    ap.add_argument("--vars", required=True, help="Solidity 状态变量声明（分号分隔）：uint256 a; address owner; mapping(address=>uint256) balance; uint256[] arr")
    ap.add_argument("--mapping", default="", help="现算 mapping 槽：name=key（key 为 hex 或十进制）")
    ap.add_argument("--array", default="", help="现算动态数组元素槽：name=index")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    slot, used = 0, 0
    out_vars, by_name = [], {}
    for decl in a.vars.split(";"):
        decl = decl.strip()
        if not decl:
            continue
        parts = decl.rsplit(None, 1)
        if len(parts) != 2:
            return fail("变量声明要写成 `类型 名字`，收到: %r" % decl)
        typ, name = parts[0].strip(), parts[1].strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            return fail("变量名非法: %r" % name)
        mm = MAPPING_RE.match(typ)
        am = ARRAY_RE.match(typ)
        entry = {"name": name, "type": typ}
        if mm:
            if used:
                slot += 1; used = 0  # mapping 不能与前面的小变量共享槽
            entry.update({"slot": slot, "offset": 0, "size": 32, "kind": "mapping"})
            slot += 1
        elif am:
            if used:
                slot += 1; used = 0
            base, ln = am.group(1).strip(), am.group(2)
            entry.update({"slot": slot, "offset": 0, "size": 32, "kind": "array_fixed" if ln else "array_dynamic"})
            slot += 1
        elif typ in ("string", "bytes"):
            if used:
                slot += 1; used = 0
            entry.update({"slot": slot, "offset": 0, "size": 32, "kind": "dynamic"})
            slot += 1
        else:
            sz = elem_size(typ)
            if sz is None:
                return fail("不认识的类型: %r（支持 uintN/intN/bool/address/bytesN/string/bytes/mapping/T[]/T[k]）" % typ)
            if sz == 32:
                if used:
                    slot += 1; used = 0
                entry.update({"slot": slot, "offset": 0, "size": 32, "kind": "value"})
                slot += 1; used = 0
            else:
                if used + sz > 32:
                    slot += 1; used = 0
                entry.update({"slot": slot, "offset": used, "size": sz, "kind": "value"})
                used += sz
        out_vars.append(entry)
        by_name[name] = entry

    def pad32(n: int) -> bytes:
        return (n % (1 << 256)).to_bytes(32, "big")

    result = {"ok": True, "vars": out_vars, "next_slot": slot}
    log = ["[存储布局] %d 个变量，下一个空闲 slot = %d" % (len(out_vars), slot)]
    for v in out_vars:
        log.append("  %-28s %-22s slot=%d offset=%d size=%d" % (v["type"], v["name"], v["slot"], v["offset"], v["size"]))
    if a.mapping:
        if "=" not in a.mapping:
            return fail("--mapping 要写成 name=key")
        name, key = a.mapping.split("=", 1)
        name, key = name.strip(), key.strip()
        v = by_name.get(name)
        if not v or v["kind"] != "mapping":
            return fail("%r 不是 mapping 变量" % name)
        try:
            kint = int(key, 16) if key.lower().startswith("0x") else int(key, 10)
        except ValueError:
            return fail("mapping key 要是 hex（0x…）或十进制整数")
        s = int.from_bytes(keccak256(pad32(kint) + pad32(v["slot"]))[-32:], "big")
        result["mapping_slot"] = {"name": name, "key": key, "slot_dec": str(s), "slot_hex": "0x%064x" % s}
        log.append("  mapping %s[%s] → slot = 0x%064x" % (name, key, s))
    if a.array:
        if "=" not in a.array:
            return fail("--array 要写成 name=index")
        name, idx_s = a.array.split("=", 1)
        name = name.strip()
        v = by_name.get(name)
        if not v or not v["kind"].startswith("array"):
            return fail("%r 不是数组变量" % name)
        try:
            idx = int(idx_s.strip())
        except ValueError:
            return fail("--array 的 index 要是整数")
        base = int.from_bytes(keccak256(pad32(v["slot"])), "big")
        s = (base + idx) % (1 << 256)
        result["array_slot"] = {"name": name, "index": idx, "base_hex": "0x%064x" % base, "slot_hex": "0x%064x" % s, "slot_dec": str(s)}
        log.append("  array %s[%d] → base=keccak(slot)=0x%064x，元素 slot = 0x%064x" % (name, idx, base, s))
    print(json.dumps(result, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())