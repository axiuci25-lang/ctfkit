#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lcg_crack.py — 线性同余伪随机数（LCG）参数恢复与预测（CTFkit · Crypto 扩展原创）

LCG：x_{n+1} = (a * x_n + c) mod m
  - 已知 m 与前 3 个连续输出 → 解 a, c；预测后续输出
  - 不知道 m 时给 ≥5 个连续输出：m 是 gcd(d2*d2 - d1*d3, d3*d3 - d2*d4) 的因子（会给出候选，可配合 --m 指定）
用法示例：
    python scripts/crypto/lcg_crack.py --seq "1,12,27,8,30" --m 31      # 已知 m
    python scripts/crypto/lcg_crack.py --seq "1,12,27,8,30"             # 不知道 m：自动找候选
    python scripts/crypto/lcg_crack.py --seq "1,12,27,8,30" --m 31 --next 3
"""
import argparse
import json
import sys


def parse_seq(s: str):
    out = []
    for part in s.replace("，", ",").split(","):
        part = part.strip()
        if not part:
            continue
        out.append(int(part, 16) if part.lower().startswith("0x") else int(part))
    return out


def solve_with_m(seq, m):
    d1 = (seq[1] - seq[0]) % m
    d2 = (seq[2] - seq[1]) % m
    if d1 == 0 or __import__("math").gcd(d1, m) != 1:
        return None
    a = d2 * pow(d1, -1, m) % m
    c = (seq[1] - a * seq[0]) % m
    return a, c


def candidate_moduli(seq):
    ds = [seq[i + 1] - seq[i] for i in range(len(seq) - 1)]
    vals = []
    for i in range(len(ds) - 2):
        d1, d2, d3 = ds[i], ds[i + 1], ds[i + 2]
        v = abs(d2 * d2 - d1 * d3)
        if v:
            vals.append(v)
    if not vals:
        return []
    import math
    g = vals[0]
    for v in vals[1:]:
        g = math.gcd(g, v)
    # 候选：g 去掉小因子后本身，以及 g 的小因子（2..100000 试除）
    cands = set()
    if 1 < g:
        cands.add(g)
        tmp = g
        d = 2
        while d * d <= tmp and d <= 200000:
            while tmp % d == 0:
                cands.add(d)
                tmp //= d
            d += 1
    # 过滤：必须能用前 3 个数解出 a,c 且全部数字都验证通过
    good = []
    for m in sorted(cands, reverse=True):
        if m <= max(seq):
            continue
        r = solve_with_m(seq, m)
        if not r:
            continue
        a, c = r
        if all((a * seq[i] + c) % m == seq[i + 1] for i in range(len(seq) - 1)):
            good.append((m, a, c))
    return good


def main():
    ap = argparse.ArgumentParser(description="LCG 参数恢复与预测：已知 m 用前 3 项解 a,c；不知道 m 用 ≥5 项找候选模数",
                                 epilog="示例: lcg_crack.py --seq \"1,12,27,8,30\" --m 31 --next 3")
    ap.add_argument("--seq", required=True, help="连续输出序列（逗号分隔，支持 0x 十六进制）")
    ap.add_argument("--m", type=int, default=0, help="模数 m（不给则自动找候选）")
    ap.add_argument("--next", type=int, default=2, help="往后预测几个输出（默认 2）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    try:
        seq = parse_seq(a.seq)
    except (ValueError, OverflowError) as e:
        msg = "序列里有无法解析为整数的项：%s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    if len(seq) < 3:
        print(json.dumps({"ok": False, "error": "至少需要 3 个连续输出"}, ensure_ascii=False) if a.json else "[!] 至少需要 3 个连续输出")
        return 2

    solved = []
    if a.m:
        r = solve_with_m(seq, a.m)
        if not r:
            print(json.dumps({"ok": False, "error": "给了 m=%d 但 d1 与 m 不互素，解不出 a" % a.m}, ensure_ascii=False) if a.json else "[!] d1 与 m 不互素，解不出 a（请检查 m 或序列）")
            return 1
        solved = [(a.m, r[0], r[1])]
    else:
        if len(seq) < 5:
            print(json.dumps({"ok": False, "error": "不知道 m 时至少需要 5 个连续输出"}, ensure_ascii=False) if a.json else "[!] 不知道 m 时至少需要 5 个连续输出（或直接给 --m）")
            return 2
        solved = candidate_moduli(seq)
        if not solved:
            print(json.dumps({"ok": False, "error": "找不到候选模数"}, ensure_ascii=False) if a.json else "[!] 找不到候选模数：序列可能不是 LCG，或需要更多项")
            return 1

    # 用第一个解预测
    m, aa, cc = solved[0]
    nxt = []
    x = seq[-1]
    for _ in range(max(0, a.next)):
        x = (aa * x + cc) % m
        nxt.append(x)
    lines = ["[LCG 解出] m=%d  a=%d  c=%d（候选 %d 组）" % (m, aa, cc, len(solved))]
    for mm, a1, c1 in solved[1:6]:
        lines.append("  其他候选：m=%d a=%d c=%d" % (mm, a1, c1))
    lines.append("[校验] 前 %d 项全部吻合：%s" % (len(seq), all((aa * seq[i] + cc) % m == seq[i + 1] for i in range(len(seq) - 1))))
    lines.append("[后续预测] %s" % ", ".join(str(v) for v in nxt))
    payload = {"ok": True, "solutions": [{"m": mm, "a": a1, "c": c1} for mm, a1, c1 in solved], "next": nxt}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())