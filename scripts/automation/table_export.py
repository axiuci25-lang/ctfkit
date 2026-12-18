#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""table_export.py — 把 runs 运行记录导出成 CSV / Markdown 表格（CTFkit · automation 方向 · 报告）

扫 runs/run-*/meta.json（可由 --runs 指定），按 manifest 补上「方向」列，状态自动分类 ok/fail/timeout，
输出 CSV（--out 以 .csv 结尾或 --format csv）或 Markdown 表格（.md / 控制台）。
适合做完一轮批量跑测后贴进题解 / 发给队友。

用法示例：
    python scripts/automation/table_export.py --out report.csv
    python scripts/automation/table_export.py --format markdown
"""
import argparse
import csv
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
ROOT = os.path.dirname(SCRIPTS)
COLS = ["run_id", "tool_id", "category", "status", "exit_code", "duration_ms", "started_at", "stdout_head"]


def load_cat_map():
    try:
        with open(os.path.join(SCRIPTS, "manifest.json"), encoding="utf-8") as f:
            return {t["id"]: t.get("category", "?") for t in json.load(f)["tools"]}
    except Exception:
        return {}


def status_of(m):
    if m.get("timed_out"):
        return "timeout"
    return "ok" if int(m.get("exit_code", -1)) == 0 else "fail"


def head_of(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip():
                    return line.strip()[:80]
    except OSError:
        pass
    return ""


def collect(runs_dir, cats):
    rows = []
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
        tid = m.get("tool_id", "?")
        rows.append({
            "run_id": m.get("run_id", name), "tool_id": tid, "category": cats.get(tid, "?"),
            "status": status_of(m), "exit_code": int(m.get("exit_code", -1)),
            "duration_ms": int(m.get("duration_ms", 0)), "started_at": m.get("started_at", 0),
            "stdout_head": head_of(os.path.join(runs_dir, name, "stdout.txt")),
        })
    rows.sort(key=lambda r: r.get("started_at") or 0)
    return rows


def to_csv(rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLS, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def to_md(rows):
    esc = lambda s: str(s).replace("|", "\\|")
    out = ["| " + " | ".join(COLS) + " |", "|" + "|".join(["---"] * len(COLS)) + "|"]
    for r in rows:
        out.append("| " + " | ".join(esc(r[c]) if c != "stdout_head" else esc(r[c]) for c in COLS) + " |")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description="把 runs 运行记录导出为 CSV 或 Markdown 表格（带方向列与状态分类）",
                                 epilog="示例: table_export.py --out report.csv 或 table_export.py --format markdown")
    ap.add_argument("--runs", default=os.path.join(ROOT, "runs"), help="runs 目录（默认 ctfkit/runs）")
    ap.add_argument("--out", default="", help="输出文件（.csv 或 .md；不给则打印到控制台）")
    ap.add_argument("--format", choices=["auto", "csv", "markdown"], default="auto", help="输出格式（auto=按 --out 扩展名猜，否则 markdown）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    if not os.path.isdir(a.runs):
        msg = "runs 目录不存在: %s" % a.runs
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    fmt = a.format
    if fmt == "auto":
        low = a.out.lower()
        fmt = "csv" if low.endswith(".csv") else "markdown"
    rows = collect(a.runs, load_cat_map())
    text = to_csv(rows) if fmt == "csv" else to_md(rows)
    if a.out:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
            with open(a.out, "w", encoding="utf-8", newline="") as f:
                f.write(text)
        except OSError as e:
            msg = "写文件失败: %s" % e
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
            return 2
    payload = {"ok": True, "format": fmt, "total": len(rows), "out": a.out, "rows": rows}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    elif a.out:
        print("[已导出] %s（%s，%d 行）" % (a.out, fmt, len(rows)))
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())