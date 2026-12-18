#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""batch_collect.py —— 汇总 batch_run.py 的 JSONL 日志。

输出：
  1) 总览（总数/成功/失败/平均耗时）；
  2) 成功清单（文件名 + 耗时 + 输出首行，方便一眼扫）；
  3) 失败清单（带 rc 与 stderr 摘要，优先看这个）；
  4) 可选导出 CSV。

示例：
  python batch_collect.py batch_out.jsonl
  python batch_collect.py batch_out.jsonl --csv report.csv --grep flag
"""
import argparse
import csv
import json
import os

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass



def load(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def first_line(s):
    for ln in (s or "").splitlines():
        ln = ln.strip()
        if ln:
            return ln[:100]
    return ""


def main():
    ap = argparse.ArgumentParser(description="汇总批量执行结果")
    ap.add_argument("jsonl", help="batch_run.py 产出的 JSONL")
    ap.add_argument("--csv", help="导出 CSV 路径")
    ap.add_argument("--grep", help="只在输出里搜这个关键词并单独列出")
    args = ap.parse_args()

    rows = load(args.jsonl)
    ok = [r for r in rows if r.get("ok")]
    bad = [r for r in rows if not r.get("ok")]
    avg = sum(r.get("ms", 0) for r in rows) / max(1, len(rows))

    print("=" * 70)
    print("总览：共 %d 条，成功 %d，失败 %d，平均耗时 %.0f ms"
          % (len(rows), len(ok), len(bad), avg))
    print("=" * 70)

    print("\n[成功]")
    for r in ok:
        print("  %-42s %6dms  %s" % (os.path.basename(r["file"])[:42], r.get("ms", 0),
                                     first_line(r.get("out", ""))))

    if bad:
        print("\n[失败]")
        for r in bad:
            print("  %-42s rc=%-8s %s" % (os.path.basename(r["file"])[:42],
                                          str(r.get("rc"))[:8],
                                          first_line(r.get("err", "")) or first_line(r.get("out", ""))))

    if args.grep:
        print("\n[关键词 %s]" % args.grep)
        hit = 0
        for r in rows:
            blob = (r.get("out", "") or "") + (r.get("err", "") or "")
            if args.grep.lower() in blob.lower():
                hit += 1
                print("  %s" % r["file"])
                for ln in blob.splitlines():
                    if args.grep.lower() in ln.lower():
                        print("      %s" % ln.strip()[:160])
        print("  命中 %d 个文件" % hit)

    if args.csv:
        keys = ["file", "ok", "rc", "ms", "cmd", "out", "err"]
        with open(args.csv, "w", encoding="utf-8-sig", newline="") as w:
            cw = csv.DictWriter(w, fieldnames=keys, extrasaction="ignore")
            cw.writeheader()
            for r in rows:
                cw.writerow(r)
        print("\n[+] CSV 写入 %s" % args.csv)


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
