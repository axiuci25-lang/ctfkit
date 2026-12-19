#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dup_files.py — 重复文件检测（CTFkit · automation · 运维/自愈 · v1.10.0）

先按文件大小分组，只对「大小相同且不止一个」的文件算 SHA-256，避免对全盘做无谓哈希。
输出重复组、可释放空间（wasted_bytes = size × (组内文件数 - 1)）。只读，不删除文件。

用法：
    python scripts/automation/dup_files.py --dir ./downloads
    python scripts/automation/dup_files.py --dir . --min-size 1024 --json
"""
import argparse
import json
import os
import sys

import _ops_common as C


def find_dups(root, min_size=0, max_size=0):
    root = os.path.abspath(root)
    by_size = {}
    scanned = 0
    for p in C.iter_files(root):
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_size < min_size or (max_size > 0 and st.st_size > max_size):
            continue
        scanned += 1
        by_size.setdefault(st.st_size, []).append(p)
    groups = []
    for size, paths in by_size.items():
        if len(paths) < 2:
            continue
        by_hash = {}
        for p in paths:
            try:
                h = C.sha256_file(p)
            except OSError:
                continue
            by_hash.setdefault(h, []).append(p)
        for h, ps in by_hash.items():
            if len(ps) < 2:
                continue
            ps_rel = sorted(os.path.relpath(p, root).replace(os.sep, "/") for p in ps)
            groups.append({"sha256": h, "size": size, "count": len(ps),
                           "wasted_bytes": size * (len(ps) - 1), "paths": ps_rel})
    groups.sort(key=lambda g: (-g["wasted_bytes"], g["sha256"]))
    return {
        "ok": True, "root": root, "scanned": scanned,
        "duplicate_groups": len(groups),
        "duplicate_extra_files": sum(g["count"] - 1 for g in groups),
        "wasted_bytes": sum(g["wasted_bytes"] for g in groups),
        "groups": groups,
    }


def main():
    ap = argparse.ArgumentParser(description="重复文件检测：大小分组 + SHA-256 确认，只读不删除")
    ap.add_argument("--dir", required=True, help="要扫描的目录")
    ap.add_argument("--min-size", type=int, default=0, help="只考虑不小于该字节数的文件（默认 0）")
    ap.add_argument("--max-size", type=int, default=0, help="只考虑不大于该字节数的文件（0=不限）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if a.min_size < 0 or a.max_size < 0:
        err = {"ok": False, "error": "min-size / max-size 不能为负"}
        print(json.dumps(err, ensure_ascii=False) if a.json else "[!] " + err["error"])
        return 2
    if not os.path.isdir(a.dir):
        err = {"ok": False, "error": "目录不存在或不是目录: %s" % a.dir}
        print(json.dumps(err, ensure_ascii=False) if a.json else "[!] " + err["error"])
        return 2
    r = find_dups(a.dir, a.min_size, a.max_size)
    if a.json:
        C.json_print(r)
        return 0
    print("[重复文件] 目录 %s · 扫描 %d 个文件" % (r["root"], r["scanned"]))
    print("  重复组 %d · 多余副本 %d 个 · 可释放 %s" % (
        r["duplicate_groups"], r["duplicate_extra_files"], C.human_size(r["wasted_bytes"])))
    for i, g in enumerate(r["groups"][:20], 1):
        print("  #%d sha256=%s size=%s wasted=%s" % (
            i, g["sha256"][:12] + "…", C.human_size(g["size"]), C.human_size(g["wasted_bytes"])))
        for p in g["paths"]:
            print("      " + p)
    if len(r["groups"]) > 20:
        print("  … 共 %d 组，仅显示前 20 组（--json 看完整结果）" % len(r["groups"]))
    print("  （只读检测，未删除文件）")
    return 0


if __name__ == "__main__":
    sys.exit(main())