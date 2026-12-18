#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cyclic_tool.py — cyclic 循环模式生成 / 偏移定位（CTFkit · Pwn 首批 5 个原创示范之一）

用 4 字节 De Bruijn 序列（字母表 a-z，26^4 = 456976 个不重复 4 字节片）生成循环模式；
溢出覆盖到返回地址后，把崩溃时的 RIP/EIP 值拿来 --offset，直接反查偏移。

用法示例：
    python scripts/pwn/cyclic_tool.py --length 64                      # 生成前 64 个字节
    python scripts/pwn/cyclic_tool.py --offset 0x6161616b              # 反查偏移（十六进制值）
    python scripts/pwn/cyclic_tool.py --offset kaaa                    # 也可以直接填 4 个字符
    python scripts/pwn/cyclic_tool.py --offset 0x6161616b --json
"""
import argparse
import json
import re
import sys

ALPHABET = "abcdefghijklmnopqrstuvwxyz"
ORDER = 4


def de_bruijn(k: int, n: int):
    """De Bruijn 序列（FKM 算法）：字母表 0..k-1 上长度 n 的每个组合恰好出现一次。"""
    a = [0] * k * n
    seq = []

    def db(t, p):
        if t > n:
            if n % p == 0:
                seq.extend(a[1:p + 1])
        else:
            a[t] = a[t - p]
            db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                db(t + 1, t)

    db(1, 1)
    return seq


_CACHE = {}


def cyclic_pattern(total: int = None) -> str:
    """完整模式 = 26^4 个字符的 De Bruijn 序列 + 前 3 个字符（让结尾处的 4 字节片也能被线性搜到）。"""
    if "full" not in _CACHE:
        idx = de_bruijn(len(ALPHABET), ORDER)
        body = "".join(ALPHABET[i] for i in idx)
        _CACHE["full"] = body + body[:ORDER - 1]
    full = _CACHE["full"]
    return full if total is None else full[:total]


def offset_of(value: str):
    """把崩溃值（0x… / 十进制 / 4 个字符）转成 4 字节串并在模式里找下标；返回 (offset, 用的字节串, 说明)。"""
    v = value.strip()
    raw = None
    how = ""
    if re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", v):
        num = int(v, 16)
        raw = num.to_bytes(8 if num > 0xFFFFFFFF else 4, "little")
        how = "按小端解释 0x%x → %r" % (num, raw)
    elif re.fullmatch(r"\d+", v) and len(v) > 4:
        num = int(v)
        raw = num.to_bytes(8 if num > 0xFFFFFFFF else 4, "little")
        how = "按小端解释十进制 %d → %r" % (num, raw)
    elif len(v) == 4:
        raw = v.encode("latin1")
        how = "按 4 个字符原样搜 %r" % raw
    else:
        return None, None, "看不懂的 --offset 格式（支持：0x 开头的十六进制值、超 4 位的十进制数、4 个字符）"
    # 先用完整 4 字节，再用低 4 字节（64 位值的高 4 字节常是 0）
    pattern = cyclic_pattern()
    for cand in (raw, raw[:4]):
        i = pattern.find(cand.decode("latin1"))
        if i >= 0:
            return i, cand.decode("latin1"), how + "，在模式里找到 %r" % cand.decode("latin1")
    # 退化：只在 3 字节里找（只覆盖到 3 个字符时）
    for ln in (3, 2):
        i = pattern.find(raw[:ln].decode("latin1"))
        if i >= 0:
            return None, raw[:ln].decode("latin1"), "只匹配到前 %d 个字节（%r）出现在偏移 %d —— 溢出可能只覆盖了部分地址" % (ln, raw[:ln].decode("latin1"), i)
    return None, None, "在 cyclic 模式里没找到 %r（确认是不是用本工具的字母表 a-z 生成的）" % raw


def main():
    ap = argparse.ArgumentParser(description="cyclic 循环模式：生成 De Bruijn 模式 / 用崩溃值反查偏移",
                                 epilog="示例: cyclic_tool.py --length 64  |  cyclic_tool.py --offset 0x6161616b")
    ap.add_argument("--length", type=int, default=128, help="生成时输出的长度（默认 128）")
    ap.add_argument("--offset", default="", help="要反查的崩溃值：0x 十六进制 / 十进制 / 4 个字符")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if a.offset:
        off, matched, note = offset_of(a.offset)
        ok = off is not None
        lines = ["[输入] %s → %s" % (a.offset, note)]
        if ok:
            lines.append("[偏移] %d（十六进制 0x%x）—— 填充 %d 字节垃圾数据后，接下来 4 字节就是返回地址/被覆盖的寄存器" % (off, off, off))
        payload = {"ok": ok, "input": a.offset, "offset": off, "matched": matched, "note": note}
        if a.json:
            print(json.dumps(payload, ensure_ascii=False, indent=1))
        else:
            print("\n".join(lines))
        return 0 if ok else 1

    n = max(1, min(a.length, len(cyclic_pattern())))
    pat = cyclic_pattern(n)
    full_len = len(cyclic_pattern())
    lines = ["[cyclic] 长度 %d（完整模式 %d 字节 = 26^4 + 3；字母表 a-z）：" % (n, full_len), pat]
    payload = {"ok": True, "length": n, "pattern": pat, "full_length": full_len, "alphabet": ALPHABET, "order": ORDER}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())