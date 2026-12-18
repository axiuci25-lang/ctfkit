#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_bytecode_scan.py — EVM 字节码静态扫描：函数选择器（PUSH4）/ 32 字节常量（PUSH32）/ 指令直方图 / 危险指令（CTFkit · 区块链 原创 · 第 22 轮）

按 EVM 指令流遍历 runtime bytecode（遇到 PUSH1..PUSH32 正确跳过立即数，不会把数据误当指令）：
  - 收集 PUSH4 常量（0x63 + 4 字节）→ 候选函数选择器（含 0xffffffff 这种 mask 会注明）
  - 收集 PUSH32 常量（0x7f + 32 字节）→ 常见 keccak 事件主题 / 常量
  - 指令直方图 & 危险/敏感指令计数：DELEGATECALL(f4) CALLCODE(f2) SELFDESTRUCT(ff) CALL(f1) CREATE2(f5) STATICCALL(fa) ORIGIN(32) TIMESTAMP(42) SSTORE(55) LOG( a0-a4)
  - --match 0xa9059cbb：判断该选择器是否在字节码里出现

用法示例：
    python scripts/blockchain/bc_bytecode_scan.py --bytecode 0x608060405263a9059cbb1461001ff4ff --json
"""
import argparse
import json
import sys

OPNAMES = {0x00: "STOP", 0x01: "ADD", 0x02: "MUL", 0x03: "SUB", 0x04: "DIV", 0x10: "LT", 0x11: "GT", 0x14: "EQ", 0x15: "ISZERO", 0x20: "SHA3",
           0x30: "ADDRESS", 0x31: "BALANCE", 0x32: "ORIGIN", 0x33: "CALLER", 0x34: "CALLVALUE", 0x35: "CALLDATALOAD", 0x36: "CALLDATASIZE", 0x37: "CALLDATACOPY",
           0x39: "CODECOPY", 0x3d: "RETURNDATASIZE", 0x3e: "RETURNDATACOPY", 0x42: "TIMESTAMP", 0x50: "POP", 0x51: "MLOAD", 0x52: "MSTORE", 0x54: "SLOAD", 0x55: "SSTORE",
           0x56: "JUMP", 0x57: "JUMPI", 0x5b: "JUMPDEST", 0xf0: "CREATE", 0xf1: "CALL", 0xf2: "CALLCODE", 0xf3: "RETURN", 0xf4: "DELEGATECALL", 0xf5: "CREATE2",
           0xfa: "STATICCALL", 0xfd: "REVERT", 0xfe: "INVALID", 0xff: "SELFDESTRUCT"}
DANGER = {0xf4: "DELEGATECALL", 0xf2: "CALLCODE", 0xff: "SELFDESTRUCT", 0xf1: "CALL", 0xf5: "CREATE2", 0xfa: "STATICCALL",
          0x32: "ORIGIN", 0x42: "TIMESTAMP", 0x55: "SSTORE", 0xa0: "LOG0", 0xa1: "LOG1", 0xa2: "LOG2", 0xa3: "LOG3", 0xa4: "LOG4"}


def main():
    ap = argparse.ArgumentParser(description="EVM 字节码静态扫描：PUSH4 选择器 / PUSH32 常量 / 指令直方图 / 危险指令",
                                 epilog="示例: bc_bytecode_scan.py --bytecode 0x6080.. --match 0xa9059cbb --json")
    ap.add_argument("--bytecode", required=True, help="runtime 字节码 hex（可带 0x）")
    ap.add_argument("--match", default="", help="可选：检查某个 4 字节选择器（如 0xa9059cbb）是否出现")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    t = a.bytecode.strip()
    if t.lower().startswith("0x"):
        t = t[2:]
    if not t or len(t) % 2:
        return fail("bytecode 必须是偶数长度 hex")
    try:
        code = bytes.fromhex(t)
    except ValueError:
        return fail("bytecode 不是合法 hex")
    selectors, push32, hist, danger = [], [], {}, {}
    i, n = 0, len(code)
    while i < n:
        op = code[i]
        hist[op] = hist.get(op, 0) + 1
        if op in DANGER:
            danger[DANGER[op]] = danger.get(DANGER[op], 0) + 1
        if 0x60 <= op <= 0x7F:
            ln = op - 0x5F
            imm = code[i + 1:i + 1 + ln]
            if len(imm) < ln:
                return fail("字节码在第 %d 字节处被截断（PUSH%d 需要 %d 字节数据）" % (i, ln, ln))
            if op == 0x63:
                selectors.append("0x" + imm.hex())
            elif op == 0x7F:
                push32.append("0x" + imm.hex())
            i += 1 + ln
            continue
        i += 1
    sel_uniq = sorted(set(selectors))
    match = a.match.strip().lower()
    if match and not match.startswith("0x"):
        match = "0x" + match
    out = {"ok": True, "length": n, "opcode_count": sum(hist.values()), "selectors": sel_uniq, "selectors_all": selectors,
           "push32": push32, "dangerous": danger, "match": match or None, "match_found": (match in sel_uniq) if match else None}
    log = ["[EVM 字节码] %d 字节 / %d 条指令" % (n, sum(hist.values()))]
    log.append("  PUSH4 选择器(%d): %s" % (len(sel_uniq), ", ".join(sel_uniq) or "-"))
    if push32:
        log.append("  PUSH32 常量(%d): %s" % (len(push32), ", ".join(x[:18] + "…" for x in push32[:6])))
    if danger:
        log.append("  危险/敏感指令: %s" % ", ".join("%s×%d" % (k, v) for k, v in sorted(danger.items())))
    if match:
        log.append("  match %s → %s" % (match, "出现在选择器表中 ✓" if out["match_found"] else "未出现在 PUSH4 里（可能被计算或不在该段）"))
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())