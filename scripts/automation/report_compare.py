#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""report_compare.py — 对比两次 runs 目录：新增/消失/状态变化/变慢（CTFkit · automation 方向 · 报告）

给两个 runs 目录（如修 bug 前 / 修 bug 后各跑一轮，或旧版 / 新版），按 run_id 对齐，
自动把每条运行分类成 ok / fail / timeout，列出：
  new_runs（只在 after 里）、removed_runs（只在 before 里）、status_changed（状态变了）、
  以及总耗时差与按工具次数差。

用法示例：
    python scripts/automation/report_compare.py --before runs_before --after runs_after
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
ROOT = os.path.dirname(SCRIPTS)


def classify(m):
    if m.get("timed_out"):
        return "timeout"
    return "ok" if int(m.get("exit_code", -1)) == 0 else "fail"


def collect(runs_dir):
    rows = {}
    if not os.path.isdir(runs_dir):
        return rows
    for name in sorted(os.listdir(runs_dir)):
        if not name.startswith("run-"):
            continue
        mp = os.path.join(runs_dir, name, "meta.json")
        if not os.path.isfile(mp):
            continue
        try:
            with open(mp, encoding="utf-8") as f:
                m = json.load(f)
        except Exception:
            continue
        rid = m.get("run_id", name)
        rows[rid] = {"run_id": rid, "tool": m.get("tool_id", "?"), "status": classify(m),
                     "duration_ms": int(m.get("duration_ms", 0))}
    return rows


def summarize(rows):
    st = {"ok": 0, "fail": 0, "timeout": 0}
    per_tool = {}
    for r in rows.values():
        st[r["status"]] = st.get(r["status"], 0) + 1
        per_tool[r["tool"]] = per_tool.get(r["tool"], 0) + 1
    return {"total": len(rows), "ok": st["ok"], "fail": st["fail"], "timeout": st["timeout"],
            "total_ms": sum(r["duration_ms"] for r in rows.values()), "per_tool": per_tool}


def main():
    ap = argparse.ArgumentParser(description="对比两个 runs 目录：自动分类每条运行状态，列出新增/消失/状态变化/耗时变化",
                                 epilog="示例: report_compare.py --before runs_old --after runs_new")
    ap.add_argument("--before", required=True, help="baseline 的 runs 目录")
    ap.add_argument("--after", required=True, help="对比目标的 runs 目录")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not os.path.isdir(a.before) or not os.path.isdir(a.after):
        msg = "目录不存在: before=%s after=%s" % (os.path.isdir(a.before), os.path.isdir(a.after))
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    b, af = collect(a.before), collect(a.after)
    sb, sa = summarize(b), summarize(af)
    new_runs = [af[k] for k in af if k not in b]
    removed_runs = [b[k] for k in b if k not in af]
    changed = []
    for k in sorted(set(b) & set(af)):
        if b[k]["status"] != af[k]["status"]:
            changed.append({"run_id": k, "tool": af[k]["tool"], "from": b[k]["status"], "to": af[k]["status"]})
    tools_changed = []
    for t in sorted(set(sb["per_tool"]) | set(sa["per_tool"])):
        x, y = sb["per_tool"].get(t, 0), sa["per_tool"].get(t, 0)
        if x != y:
            tools_changed.append({"tool": t, "before": x, "after": y, "delta": y - x})
    lines = ["[对比] before：%d 条（ok %d / fail %d / timeout %d，%d ms）" % (sb["total"], sb["ok"], sb["fail"], sb["timeout"], sb["total_ms"]),
             "[对比] after ：%d 条（ok %d / fail %d / timeout %d，%d ms）" % (sa["total"], sa["ok"], sa["fail"], sa["timeout"], sa["total_ms"]),
             "[新增] %d 条：%s" % (len(new_runs), ", ".join("%s(%s,%s)" % (r["run_id"], r["tool"], r["status"]) for r in new_runs) or "-"),
             "[消失] %d 条：%s" % (len(removed_runs), ", ".join(r["run_id"] for r in removed_runs) or "-"),
             "[状态变化] %d 条：%s" % (len(changed), ", ".join("%s %s→%s" % (c["run_id"], c["from"], c["to"]) for c in changed) or "-")]
    payload = {"ok": True, "before": a.before, "after": a.after, "summary_before": sb, "summary_after": sa,
               "new_runs": new_runs, "removed_runs": removed_runs, "status_changed": changed, "tools_changed": tools_changed}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())