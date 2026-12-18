#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fmt_offset.py — 格式化字符串偏移定位（CTFkit · Pwn 首批 5 个原创示范之一）

两种用法：
  * 给了 --sample（程序打印出来的一串 %p 输出，例如 "0x7ffd... 0x1 0x41414141 0x0 ..."）：
    在输出里找填充标记 0x41414141（"AAAA"）或 0x4141414141414141（"AAAAAAAA"），它在第几个参数就是偏移；
  * 不给 --sample：打印探测步骤 + 生成一条探测格式串（--count 控制取多少个 %N$p）：
    发 AAAA.%1$p.%2$p... 或直接 %1$p.%2$p... 看第几个参数的回显是你的输入。

用法示例：
    python scripts/pwn/fmt_offset.py --sample "0x7ffd1234 0x1 0x41414141 0x0"
    python scripts/pwn/fmt_offset.py --count 10
    python scripts/pwn/fmt_offset.py --sample "0x1 0x41414141" --json
"""
import argparse
import json
import re
import sys

MARKERS = {0x41414141: "0x41414141（AAAA，32 位）", 0x4141414141414141: "0x4141414141414141（AAAAAAAA，64 位）"}


def parse_tokens(sample: str):
    """把 sample 里十六进制/十进制 token 按出现顺序变成 (原文, 数值) 列表。"""
    out = []
    for m in re.finditer(r"0[xX][0-9a-fA-F]+|\b\d+\b", sample):
        tok = m.group(0)
        try:
            out.append((tok, int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)))
        except ValueError:
            pass
    return out


def find_offset(sample: str):
    toks = parse_tokens(sample)
    for idx, (tok, val) in enumerate(toks, 1):
        if val in MARKERS:
            return {"offset": idx, "token": tok, "marker": MARKERS[val], "total_tokens": len(toks)}
        # 也容忍 0x...41414141... 这种高位被占用的值（32 位模式只比低 32 位）
        if (val & 0xFFFFFFFF) in MARKERS and val not in MARKERS:
            return {"offset": idx, "token": tok, "marker": MARKERS[val & 0xFFFFFFFF] + "（低 32 位命中，高位非 0）", "total_tokens": len(toks)}
    # 文本里直接出现 '41414141' 的情况（比如 %s 泄露或十六进制串）
    i = sample.find("41414141")
    if i >= 0:
        return {"offset": None, "token": sample[max(0, i - 2):i + 10], "marker": "文本里出现 41414141（没法直接定位第几个参数，建议用 %p 逐个看）", "total_tokens": len(toks)}
    return None


def main():
    ap = argparse.ArgumentParser(description="格式化字符串偏移定位：分析 %p 样本 或 生成探测格式串",
                                 epilog="示例: fmt_offset.py --sample \"0x7ffd... 0x1 0x41414141 0x0\"")
    ap.add_argument("--sample", default="", help="程序用 %%p 打印回来的一行输出（含 AAAA 标记）")
    ap.add_argument("--count", type=int, default=10, help="生成探测串时取前 N 个参数（默认 10）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if a.sample:
        r = find_offset(a.sample)
        payload = {"ok": r is not None, "sample": a.sample, "result": r}
        if r:
            lines = ["[样本] %s" % a.sample.strip()[:160],
                     "[结果] 找到标记 %s → 它是第 %s 个参数" % (r["marker"], r["offset"] if r["offset"] is not None else "?")]
            if r["offset"] is not None:
                lines.append("       偏移（offset） = %d（64 位程序里通常写 payload = flat({%d: p64(目标地址)})）" % (r["offset"], r["offset"] * 8))
        else:
            lines = ["[样本] %s" % a.sample.strip()[:160],
                     "[结果] 没找到 0x41414141 / 0x4141414141414141。确认输入是 AAAA（或 AAAAAAAA），并多用几个 %p 再试。"]
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
        return 0 if r and r.get("offset") is not None else 1

    n = max(1, min(a.count, 64))
    probe_plain = ".".join("%%%d$p" % i for i in range(1, n + 1))
    probe_marked = "AAAA." + probe_plain
    lines = [
        "[探测步骤]",
        "  1) 先发  %s" % probe_plain,
        "     看前几个参数：0x41414141 说明 %p 直接读到了输入（偏移靠前）；全是 0x7f... 说明在栈/寄存器更远处。",
        "  2) 再发  %s" % probe_marked,
        "     第几段回显 0x41414141（或 0x4141414141414141），那个序号就是偏移（%1$p 对应第 1 个；AAAA. 占第 1 个）。",
        "  3) 拿到样本后：python fmt_offset.py --sample \"<把那一行输出粘进来>\" 直接算出偏移。",
    ]
    payload = {"ok": True, "count": n, "probe_plain": probe_plain, "probe_marked": probe_marked}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())