#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""disk_scan.py — 目录空间体检（CTFkit · automation · 运维/自愈 · v1.10.0）

统计目录总大小、按扩展名分布、Top N 大文件（默认 10），可设 --min-mb 只看超过阈值的文件。
只读扫描，不删除任何文件；清理前先看清楚空间都被谁占了。

用法：
    python scripts/automation/disk_scan.py --dir .
    python scripts/automation/disk_scan.py --dir C:/Users/me/Downloads --top 5 --min-mb 10 --json
"""
import argparse
import os
import sys

import _ops_common as C


def scan(root, top=10, min_mb=0.0):
    root = os.path.abspath(root)
    min_bytes = int(max(0.0, min_mb) * 1024 * 1024)
    files = []
    total = 0
    by_ext = {}
    for p in C.iter_files(root):
        try:
            size = os.path.getsize(p)
        except OSError:
            continue
        total += size
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        ext = os.path.splitext(p)[1].lower() or "(无扩展名)"
        ent = by_ext.setdefault(ext, {"ext": ext, "count": 0, "bytes": 0})
        ent["count"] += 1
        ent["bytes"] += size
        if size >= min_bytes:
            files.append({"path": rel, "bytes": size})
    files.sort(key=lambda x: (-x["bytes"], x["path"]))
    exts = sorted(by_ext.values(), key=lambda x: (-x["bytes"], x["ext"]))
    return {
        "ok": True, "root": root, "file_count": sum(e["count"] for e in exts), "total_bytes": total,
        "min_mb": min_mb, "over_min_count": len(files),
        "by_ext": exts, "top_files": files[:max(1, top)],
    }


def main():
    ap = argparse.ArgumentParser(description="目录空间体检：总大小、扩展名分布、Top N 大文件（只读，不删文件）")
    ap.add_argument("--dir", required=True, help="要扫描的目录")
    ap.add_argument("--top", type=int, default=10, help="列出最大的前 N 个文件（默认 10）")
    ap.add_argument("--min-mb", type=float, default=0.0, help="只统计/列出大于等于该大小的文件（MB，默认 0=全部）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not os.path.isdir(a.dir):
        err = {"ok": False, "error": "目录不存在或不是目录: %s" % a.dir}
        print(__import__("json").dumps(err, ensure_ascii=False) if a.json else "[!] " + err["error"])
        return 2
    r = scan(a.dir, max(1, a.top), a.min_mb)
    if a.json:
        C.json_print(r)
        return 0
    print("[空间体检] %s" % r["root"])
    print("  文件 %d 个 · 合计 %s" % (r["file_count"], C.human_size(r["total_bytes"])))
    print("  扩展名 Top 8：")
    for e in r["by_ext"][:8]:
        print("    %-12s %4d 个  %10s" % (e["ext"], e["count"], C.human_size(e["bytes"])))
    print("  大文件 Top %d（≥ %.2f MB，候选 %d 个）：" % (len(r["top_files"]), r["min_mb"], r["over_min_count"]))
    for f in r["top_files"]:
        print("    %10s  %s" % (C.human_size(f["bytes"]), f["path"]))
    print("  （只读扫描，未删除任何文件）")
    return 0


if __name__ == "__main__":
    sys.exit(main())