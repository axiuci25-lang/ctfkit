#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""jsonl_report.py — JSON Lines 日志筛选与聚合（CTFkit · automation · 报告/计划 · v1.10.0）

读 .jsonl（每行一个 JSON 对象）：统计总行/坏行，按 --where key=value（可多次，AND）过滤，
按 --group-by key（支持 a.b 点路径）分组计数，并给出前几个样例记录。坏行容错跳过不崩。

用法：
    python scripts/automation/jsonl_report.py --file watch_history.jsonl --group-by status --json
    python scripts/automation/jsonl_report.py --file runs.jsonl --where status=ok --group-by tool --top 5
"""
import argparse
import json
import os
import sys

import _ops_common as C


def get_dotted(obj, path):
    cur = obj
    for part in str(path).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def render(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, sort_keys=True)
    return str(v)


def analyze(lines_text, where=None, group_by=""):
    where = where or []
    total_lines, bad_lines = 0, 0
    matched = []
    for line in lines_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        total_lines += 1
        try:
            rec = json.loads(s)
        except Exception:
            bad_lines += 1
            continue
        if not isinstance(rec, dict):
            bad_lines += 1
            continue
        ok = True
        for k, expected in where:
            if render(get_dotted(rec, k)) != expected:
                ok = False
                break
        if ok:
            matched.append(rec)
    groups = None
    if group_by:
        counts = {}
        for rec in matched:
            k = render(get_dotted(rec, group_by)) or "(missing)"
            counts[k] = counts.get(k, 0) + 1
        groups = [{"key": k, "count": n} for k, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    return {"total_lines": total_lines, "bad_lines": bad_lines, "matched": len(matched), "groups": groups, "records": matched}


def main():
    ap = argparse.ArgumentParser(description="JSONL 筛选与聚合：--where 过滤、--group-by 分组计数、坏行容错")
    ap.add_argument("--file", required=True, help="JSONL 文件（每行一个 JSON 对象）")
    ap.add_argument("--where", action="append", default=[], help="过滤条件 key=value（可多次，AND；支持 a.b）")
    ap.add_argument("--group-by", default="", help="按该字段分组计数（支持 a.b）")
    ap.add_argument("--top", type=int, default=10, help="分组最多显示前 N 项（默认 10）")
    ap.add_argument("--sample", type=int, default=3, help="输出前 N 条匹配记录作样例（默认 3，0=不输出）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def err(msg):
        obj = {"ok": False, "error": msg}
        print(json.dumps(obj, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    if not os.path.isfile(a.file):
        return err("文件不存在: %s" % a.file)
    where = []
    for w in a.where:
        if "=" not in w:
            return err("--where 需写成 key=value: %s" % w)
        k, v = w.split("=", 1)
        if not k.strip():
            return err("--where 的 key 不能为空: %s" % w)
        where.append((k.strip(), v))
    try:
        text = open(a.file, "r", encoding="utf-8", errors="replace").read()
    except OSError as e:
        return err("读取失败: %s" % e)
    r = analyze(text, where, a.group_by.strip())
    result = {"ok": True, "file": os.path.abspath(a.file), "where": a.where, "group_by": a.group_by.strip(),
              "total_lines": r["total_lines"], "bad_lines": r["bad_lines"], "matched": r["matched"],
              "groups": (r["groups"][:max(1, a.top)] if r["groups"] is not None else None),
              "sample": r["records"][:max(0, a.sample)]}
    if a.json:
        C.json_print(result)
    else:
        print("[JSONL 报告] %s" % result["file"])
        print("  有效/总行 %d/%d · 坏行 %d · 匹配 %d" % (
            r["total_lines"] - r["bad_lines"], r["total_lines"], r["bad_lines"], r["matched"]))
        if result["groups"] is not None:
            print("  分组（%s，前 %d）：" % (a.group_by, len(result["groups"])))
            for g in result["groups"]:
                print("    %-24s %d" % (g["key"], g["count"]))
        for rec in result["sample"]:
            print("  样例: " + json.dumps(rec, ensure_ascii=False)[:180])
    return 0


if __name__ == "__main__":
    sys.exit(main())