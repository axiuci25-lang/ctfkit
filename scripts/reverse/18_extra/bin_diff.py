#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bin_diff.py — 两份二进制/文件差异对比（CTFkit 原创 · reverse 扩展）

比较两个文件的字节级差异：大小、相同/不同字节数、首个差异偏移、差异连续区段（start..end + 两边 hex）。
适合补丁前后对比、看题目给了两个「只差几字节」的文件到底改了啥。

用法示例：
    python scripts/reverse/18_extra/bin_diff.py --a orig.bin --b patched.bin
"""
import argparse
import json
import sys


def main():
    ap = argparse.ArgumentParser(description="二进制差异对比：大小/不同字节数/首个差异/差异区段(含 hex 上下文)",
                                 epilog="示例: bin_diff.py --a orig.bin --b patched.bin")
    ap.add_argument("--a", required=True, help="文件 A（baseline）")
    ap.add_argument("--b", required=True, help="文件 B（对比）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        da = open(a.a, "rb").read()
        db = open(a.b, "rb").read()
    except OSError as e:
        print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件")
        return 2
    n = min(len(da), len(db))
    diffs = [i for i in range(n) if da[i] != db[i]]
    regions = []
    if diffs:
        start = prev = diffs[0]
        for off in diffs[1:]:
            if off == prev + 1:
                prev = off
                continue
            regions.append((start, prev)); start = prev = off
        regions.append((start, prev))
    sig = len(da) - len(db)
    identical = (da == db)
    out_regions = [{"start": s, "end": e, "len": e - s + 1, "a_hex": da[s:min(e + 1, s + 32)].hex(),
                    "b_hex": db[s:min(e + 1, s + 32)].hex()} for s, e in regions[:30]]
    out = {"ok": True, "size_a": len(da), "size_b": len(db), "identical": identical,
           "diff_bytes": len(diffs), "first_diff": diffs[0] if diffs else None,
           "tail_delta": sig, "region_count": len(regions), "regions": out_regions}
    log = ["[diff] %s (%d B) vs %s (%d B) → %s" % (a.a, len(da), a.b, len(db), "完全相同" if identical else "有差异"),
           "  共同长度 %d 中不同字节 %d 个；首个差异偏移 %s；长度差 %+d" % (n, len(diffs), hex(diffs[0]) if diffs else "-", sig)]
    for rg in out_regions[:10]:
        log.append("  @0x%X..0x%X (%d B)  A=%s  B=%s" % (rg["start"], rg["end"], rg["len"], rg["a_hex"], rg["b_hex"]))
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())