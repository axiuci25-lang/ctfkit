#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_report.py — 把 ctfkit 的 runs/ 运行记录汇总成 Markdown 报告（CTFkit · 自动化方向原创）

读 runs/run-*/meta.json（run_id / tool_id / args / exit_code / timed_out / duration_ms / started_at），
统计总次数、成功/失败/超时、总耗时、每个工具用的次数；可选 --out 写 .md 文件。

用法示例：
    python scripts/automation/run_report.py
    python scripts/automation/run_report.py --runs runs --out report.md
"""
import argparse
import datetime
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
ROOT = os.path.dirname(SCRIPTS)


def collect(runs_dir: str):
    rows = []
    if not os.path.isdir(runs_dir):
        return rows
    for name in sorted(os.listdir(runs_dir)):
        if not name.startswith("run-"):
            continue
        meta_path = os.path.join(runs_dir, name, "meta.json")
        if not os.path.isfile(meta_path):
            continue
        try:
            m = json.load(open(meta_path, encoding="utf-8"))
        except Exception:
            continue
        rows.append({
            "run_id": m.get("run_id", name), "tool": m.get("tool_id", "?"), "exit": m.get("exit_code", -1),
            "timed_out": bool(m.get("timed_out", False)), "duration_ms": int(m.get("duration_ms", 0)),
            "started_at": m.get("started_at", 0), "args": m.get("args", []),
            "stdout_head": _head(os.path.join(runs_dir, name, "stdout.txt")),
        })
    rows.sort(key=lambda r: r["started_at"])
    return rows


def _head(path: str) -> str:
    try:
        for line in open(path, encoding="utf-8", errors="replace"):
            if line.strip():
                return line.strip()[:80]
    except OSError:
        pass
    return ""


def main():
    ap = argparse.ArgumentParser(description="汇总 ctfkit runs/ 目录的运行记录为 Markdown 报告（成功/失败/耗时/按工具统计）",
                                 epilog="示例: run_report.py --runs runs --out report.md")
    ap.add_argument("--runs", default=os.path.join(ROOT, "runs"), help="runs 目录（默认 ctfkit/runs）")
    ap.add_argument("--out", default="", help="可选：写到该 .md 文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    rows = collect(a.runs)
    total = len(rows)
    ok_n = sum(1 for r in rows if r["exit"] == 0 and not r["timed_out"])
    to_n = sum(1 for r in rows if r["timed_out"])
    total_ms = sum(r["duration_ms"] for r in rows)
    per_tool = {}
    for r in rows:
        per_tool[r["tool"]] = per_tool.get(r["tool"], 0) + 1
    lines = ["# CTFkit 运行报告", "",
             "- 生成时间：%s" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
             "- 记录数：%d（成功 %d · 失败 %d · 超时 %d）" % (total, ok_n, total - ok_n, to_n),
             "- 总耗时：%.2f 秒" % (total_ms / 1000.0), ""]
    if per_tool:
        lines += ["## 按工具统计", "", "| 工具 | 次数 |", "|---|---|"]
        for k, v in sorted(per_tool.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append("| %s | %d |" % (k, v))
        lines.append("")
    if rows:
        lines += ["## 明细", "", "| 时间 | 工具 | 状态 | 耗时(ms) | 输出首行 |", "|---|---|---|---|---|"]
        for r in rows[-30:]:
            t = datetime.datetime.fromtimestamp(r["started_at"] / 1000.0).strftime("%m-%d %H:%M:%S") if r["started_at"] else "-"
            st = "超时" if r["timed_out"] else ("exit 0" if r["exit"] == 0 else "exit %d" % r["exit"])
            head = r["stdout_head"].replace("|", "\\|")
            lines.append("| %s | %s | %s | %d | %s |" % (t, r["tool"], st, r["duration_ms"], head))
    else:
        lines.append("（runs/ 里还没有记录：先用工具页或 runner 跑一次任务。）")
    md = "\n".join(lines) + "\n"
    if a.out:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
            open(a.out, "w", encoding="utf-8").write(md)
            if not a.json:
                print("[已写出] %s（%d 字节）" % (a.out, len(md.encode("utf-8"))))
        except Exception as e:
            # 第 24 轮猴子测试修复：--json 模式下失败也要输出合法 JSON（{"ok": false}），此前只打纯文本导致 JSON 消费者解析失败
            if a.json:
                print(json.dumps({"ok": False, "error": "写文件失败: %s" % e}, ensure_ascii=False))
            else:
                print("[!] 写文件失败: %s" % e)
            return 2
    if a.json:
        print(json.dumps({"ok": True, "runs_dir": a.runs, "total": total, "ok_count": ok_n, "timeout": to_n,
                          "total_ms": total_ms, "per_tool": per_tool, "rows": rows[-30:], "out": a.out}, ensure_ascii=False, indent=1))
    elif not a.out:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())