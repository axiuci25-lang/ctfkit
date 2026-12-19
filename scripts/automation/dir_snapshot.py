#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dir_snapshot.py — 目录 SHA-256 快照与差异对比（CTFkit · automation · 运维/自愈 · v1.10.0）

把目录里每个普通文件的相对路径、大小、SHA-256 存成快照 JSON；之后可再次 --compare 对比：
  · added   = 快照里没有、现在新增
  · removed = 快照里有、现在消失
  · changed = 大小或 SHA-256 变了
退出码：0 一致/保存成功；1 对比发现差异；2 参数/坏快照。只读目录，不改源文件。

用法：
    python scripts/automation/dir_snapshot.py --dir ./scripts --save snapshot.json
    python scripts/automation/dir_snapshot.py --dir ./scripts --compare snapshot.json --json
"""
import argparse
import json
import os
import sys

import _ops_common as C


def build_snapshot(root):
    root = os.path.abspath(root)
    files = {}
    total = 0
    for p in C.iter_files(root):
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        try:
            size = os.path.getsize(p)
            digest = C.sha256_file(p)
        except OSError:
            continue
        files[rel] = {"size": size, "sha256": digest}
        total += size
    return {"version": 1, "root": root, "files": files, "count": len(files), "total_bytes": total}


def compare_snapshots(old, new):
    oldf = old.get("files") if isinstance(old.get("files"), dict) else {}
    newf = new.get("files") if isinstance(new.get("files"), dict) else {}
    added = sorted(set(newf) - set(oldf))
    removed = sorted(set(oldf) - set(newf))
    changed = []
    same = 0
    for rel in sorted(set(oldf) & set(newf)):
        a, b = oldf[rel], newf[rel]
        if not isinstance(a, dict) or not isinstance(b, dict) or a.get("sha256") != b.get("sha256") or a.get("size") != b.get("size"):
            changed.append(rel)
        else:
            same += 1
    return {"same": not added and not removed and not changed, "same_count": same,
            "added": added, "removed": removed, "changed": changed}


def main():
    ap = argparse.ArgumentParser(description="目录 SHA-256 快照与差异对比（保存 / 对比）")
    ap.add_argument("--dir", required=True, help="要快照/对比的目录")
    ap.add_argument("--save", default="", help="把当前快照写入该 JSON 文件")
    ap.add_argument("--compare", default="", help="读取旧快照 JSON 并与当前目录对比")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def err(msg, code=2):
        obj = {"ok": False, "error": msg}
        print(json.dumps(obj, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isdir(a.dir):
        return err("目录不存在或不是目录: %s" % a.dir)
    if not a.save and not a.compare:
        return err("至少给 --save 或 --compare 之一")
    snap = build_snapshot(a.dir)
    result = {"ok": True, "root": snap["root"], "files": snap["count"], "total_bytes": snap["total_bytes"],
              "saved": None, "compare": None}
    if a.save:
        save_abs = os.path.abspath(a.save)
        try:
            parent = os.path.dirname(save_abs)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(save_abs, "w", encoding="utf-8", newline="\n") as f:
                json.dump(snap, f, ensure_ascii=False, sort_keys=True, indent=1)
        except OSError as e:
            return err("写入快照失败: %s" % e)
        result["saved"] = save_abs
    if a.compare:
        cmp_abs = os.path.abspath(a.compare)
        if not os.path.isfile(cmp_abs):
            return err("快照文件不存在: %s" % a.compare)
        try:
            old = json.load(open(cmp_abs, encoding="utf-8"))
            if not isinstance(old, dict) or not isinstance(old.get("files"), dict):
                raise ValueError("快照缺少 files 对象")
        except Exception as e:
            return err("快照文件无法解析: %s" % e)
        diff = compare_snapshots(old, snap)
        diff["snapshot"] = cmp_abs
        result["compare"] = diff
        result["ok"] = diff["same"]
    if a.json:
        C.json_print(result)
    else:
        print("[目录快照] %s · %d 文件 · %s" % (result["root"], result["files"], C.human_size(result["total_bytes"])))
        if result["saved"]:
            print("  已保存快照：%s" % result["saved"])
        cmp = result["compare"]
        if cmp:
            if cmp["same"]:
                print("  ✅ 与快照一致（%d 个文件相同）" % cmp["same_count"])
            else:
                print("  ❌ 与快照不同：新增 %d · 消失 %d · 变更 %d" % (len(cmp["added"]), len(cmp["removed"]), len(cmp["changed"])))
                for k in ("added", "removed", "changed"):
                    for p in cmp[k][:20]:
                        print("    [%s] %s" % (k, p))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())