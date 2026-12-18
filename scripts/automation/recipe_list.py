#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recipe_list.py — 列出所有「一键做题」recipe 配方（CTFkit · automation 方向原创 · 第 13 轮）

扫 recipes/ 目录（或 --dir 指定）下的 *.json 配方，输出：名字 / 标题 / 方向 / 变量 / 步数 / 说明。
配方怎么用：auto_recipe_run --recipe <名字> --vars "file=xxx; url=yyy"

用法示例：
    python scripts/automation/recipe_list.py
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
ROOT = os.path.dirname(SCRIPTS)
DEFAULT_DIR = os.path.join(ROOT, "recipes")


def main():
    ap = argparse.ArgumentParser(description="列出 recipes/*.json 一键做题配方（名字/标题/方向/变量/步数/说明）",
                                 epilog="示例: recipe_list.py 或 recipe_list.py --dir recipes")
    ap.add_argument("--dir", default=DEFAULT_DIR, help="配方目录（默认 ctfkit/recipes）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not os.path.isdir(a.dir):
        msg = "配方目录不存在: %s" % a.dir
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    rows, bad = [], []
    for fn in sorted(os.listdir(a.dir)):
        if not fn.endswith(".json"):
            continue
        p = os.path.join(a.dir, fn)
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
            steps = d.get("steps") or []
            if not isinstance(steps, list) or not steps:
                bad.append({"file": fn, "error": "steps 为空"})
                continue
            rows.append({"name": d.get("name") or fn[:-5], "title": d.get("title", ""), "desc": d.get("desc", ""),
                         "category": d.get("category", ""), "vars": [v.get("name") for v in (d.get("vars") or []) if isinstance(v, dict)],
                         "steps": len(steps), "file": fn})
        except Exception as e:
            bad.append({"file": fn, "error": str(e)[:120]})
    log = ["[配方] %d 个（目录 %s）" % (len(rows), a.dir)]
    for r in rows:
        log.append("  %-24s [%s] 变量=(%s) %d 步  %s" % (r["name"], r["category"] or "-", ",".join(r["vars"]) or "-", r["steps"], r["title"]))
    if bad:
        log.append("  [坏配方] %s" % "; ".join("%s: %s" % (x["file"], x["error"]) for x in bad))
    payload = {"ok": True, "dir": a.dir, "count": len(rows), "recipes": rows, "bad": bad}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())