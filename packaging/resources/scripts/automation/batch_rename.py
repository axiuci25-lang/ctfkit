#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""batch_rename.py — 批量重命名（CTFkit · automation 方向 · 文件批处理）

整理下载目录/题目附件用：对目录里的文件批量做「查找替换 / 正则替换 / 加前后缀 / 顺序编号」。
**默认只出计划不改名**（dry-run），确认计划没问题再加 --apply 才真的改。
新名字冲突（和现有文件重名 / 两个文件改成同一个名字）的条目会被跳过并列在 conflicts 里。

用法示例：
    python scripts/automation/batch_rename.py --dir ./samples --find " " --replace "_" --prefix "p_"
    python scripts/automation/batch_rename.py --dir ./samples --find " " --replace "_" --prefix "p_" --apply
"""
import argparse
import json
import os
import re
import sys


def split_ext(name):
    stem, ext = os.path.splitext(name)
    return stem, ext


def build_plan(files, a):
    plan, conflicts = [], []
    rx = re.compile(a.regex) if a.regex else None
    used = set()
    for idx, old in enumerate(files, 1):
        stem, ext = split_ext(old)
        new_stem = stem
        if rx is not None:
            new_stem = rx.sub(a.replace or "", new_stem)
        elif a.find:
            new_stem = new_stem.replace(a.find, a.replace or "")
        if a.number:
            new_stem = "%s%03d" % (a.prefix or "", idx)
            new_name = new_stem + ext
        else:
            new_name = (a.prefix or "") + new_stem + (a.suffix or "") + ext
        if new_name == old:
            continue
        if new_name in used or new_name in files or os.path.exists(os.path.join(a.dir, new_name)):
            conflicts.append({"old": old, "new": new_name, "reason": "目标已存在或重名"})
            continue
        used.add(new_name)
        plan.append({"old": old, "new": new_name})
    return plan, conflicts


def main():
    ap = argparse.ArgumentParser(description="批量重命名（查找替换/正则/加前后缀/顺序编号）；默认只出计划，加 --apply 才真改",
                                 epilog="示例: batch_rename.py --dir ./samples --find \" \" --replace \"_\" --prefix \"p_\"")
    ap.add_argument("--dir", required=True, help="要处理的目录（只处理第一层文件）")
    ap.add_argument("--find", default="", help="文件名（不含扩展名）里要替换的子串")
    ap.add_argument("--replace", default="", help="替换成什么（默认空=删除）")
    ap.add_argument("--regex", default="", help="正则替换（与 --find 二选一，优先）")
    ap.add_argument("--prefix", default="", help="加前缀；--number 时作为编号前缀")
    ap.add_argument("--suffix", default="", help="加后缀（在扩展名之前）")
    ap.add_argument("--number", action="store_true", help="按名字排序编号为 前缀001、前缀002…（保留各自扩展名）")
    ap.add_argument("--apply", action="store_true", help="真的执行重命名（不加只是干跑计划）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    if not os.path.isdir(a.dir):
        msg = "目录不存在: %s" % a.dir
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    if a.regex:
        try:
            re.compile(a.regex)
        except re.error as e:
            msg = "正则不合法: %s" % e
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
            return 2
    files = sorted(n for n in os.listdir(a.dir) if os.path.isfile(os.path.join(a.dir, n)))
    plan, conflicts = build_plan(files, a)
    renamed = []
    if a.apply:
        for p in plan:
            try:
                os.rename(os.path.join(a.dir, p["old"]), os.path.join(a.dir, p["new"]))
                renamed.append(p)
            except OSError as e:
                conflicts.append({"old": p["old"], "new": p["new"], "reason": str(e)})
    log = ["%s → %s" % (p["old"], p["new"]) for p in plan]
    if conflicts:
        log += ["[冲突跳过] %s → %s（%s）" % (c["old"], c["new"], c["reason"]) for c in conflicts]
    log.append("[批量重命名] %d 个文件，计划改 %d 个，冲突 %d 个，%s" % (
        len(files), len(plan), len(conflicts), ("已重命名 %d 个" % len(renamed)) if a.apply else "dry-run 未改任何文件（加 --apply 执行）"))
    payload = {"ok": True, "applied": bool(a.apply), "dir": a.dir, "total": len(files),
               "planned": plan, "conflicts": conflicts, "renamed": len(renamed)}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())