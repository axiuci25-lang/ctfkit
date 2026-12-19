#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""backup_verify.py — 目录备份一致性校验（CTFkit · automation · 运维/自愈 · v1.10.0）

对比「源目录」与「备份目录」的所有普通文件（相对路径 + 大小 + SHA-256）：
  · missing  = 源里有、备份里没有
  · extra    = 备份里有、源里没有（多出来的旧文件/垃圾）
  · changed  = 两边都有但大小或 SHA-256 不同
  · same     = 完全一致
退出码：0 完全一致；1 有差异（仍是合法 JSON）；2 参数/目录错误。只读，不写任何文件。

用法：
    python scripts/automation/backup_verify.py --src ./docs --backup D:/backup/docs
    python scripts/automation/backup_verify.py --src ./docs --backup D:/backup/docs --json
"""
import argparse
import json
import os
import sys

import _ops_common as C


def tree_map(root):
    out = {}
    for p in C.iter_files(root):
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        try:
            size = os.path.getsize(p)
            digest = C.sha256_file(p)
        except OSError:
            continue
        out[rel] = {"size": size, "sha256": digest}
    return out


def verify(src, backup):
    src = os.path.abspath(src)
    backup = os.path.abspath(backup)
    sm = tree_map(src)
    bm = tree_map(backup)
    missing = sorted(set(sm) - set(bm))
    extra = sorted(set(bm) - set(sm))
    changed = []
    same = 0
    for rel in sorted(set(sm) & set(bm)):
        a, b = sm[rel], bm[rel]
        if a["sha256"] == b["sha256"] and a["size"] == b["size"]:
            same += 1
        else:
            changed.append({"path": rel, "src_size": a["size"], "backup_size": b["size"],
                            "src_sha256": a["sha256"], "backup_sha256": b["sha256"]})
    ok = not missing and not extra and not changed
    return {"ok": ok, "src": src, "backup": backup, "source_files": len(sm), "backup_files": len(bm),
            "same": same, "missing": missing, "extra": extra, "changed": changed}


def main():
    ap = argparse.ArgumentParser(description="目录备份一致性校验：缺失/多出/内容变更（只读）")
    ap.add_argument("--src", required=True, help="源目录")
    ap.add_argument("--backup", required=True, help="备份目录")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    for label, p in (("源目录", a.src), ("备份目录", a.backup)):
        if not os.path.isdir(p):
            err = {"ok": False, "error": "%s不存在或不是目录: %s" % (label, p)}
            print(json.dumps(err, ensure_ascii=False) if a.json else "[!] " + err["error"])
            return 2
    r = verify(a.src, a.backup)
    if a.json:
        C.json_print(r)
    else:
        print("[备份校验] 源 %s / 备份 %s" % (r["src"], r["backup"]))
        print("  源 %d 文件 · 备份 %d 文件 · 一致 %d" % (r["source_files"], r["backup_files"], r["same"]))
        if r["ok"]:
            print("  ✅ 备份与源完全一致")
        else:
            print("  ❌ 发现差异：缺失 %d · 多出 %d · 变更 %d" % (len(r["missing"]), len(r["extra"]), len(r["changed"])))
            for p in r["missing"]:
                print("    [missing] " + p)
            for p in r["extra"]:
                print("    [extra]   " + p)
            for c in r["changed"]:
                print("    [changed] %s（源 %d B / 备份 %d B）" % (c["path"], c["src_size"], c["backup_size"]))
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())