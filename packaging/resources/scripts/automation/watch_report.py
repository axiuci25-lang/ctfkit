#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_report.py — 巡检报告（CTFkit · automation · 定时巡检，原创 stdlib）

读 watch_run.py / watch_loop.py 写出的 JSONL 历史事件，按 URL 汇总：
  检查次数 / 可用率 / 状态码分布 / 最近状态与时间 / 内容变更次数；
并列出变更时间线（字段 old → new）。文本模式输出 Markdown（可 --out 写文件）；--json 输出结构化结果。

用法示例：
    python scripts/automation/watch_report.py --history watch_history.jsonl --out watch_report.md
    python scripts/automation/watch_report.py --history watch_history.jsonl --json
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402


def fmt_ts(ts):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except Exception:
        return str(ts)


def load_events(path):
    return C.load_history(path)


def aggregate(events):
    agg = {}
    changes = []
    for ev in events:
        url = str(ev.get("url"))
        t = agg.setdefault(url, {"url": url, "name": "", "first_ts": ev.get("ts"), "last_ts": ev.get("ts"),
                                 "total": 0, "ok_count": 0, "fail_count": 0, "status_counts": {},
                                 "changed_count": 0, "latest": None})
        if ev.get("name"):
            t["name"] = ev["name"]
        ts = ev.get("ts")
        if ts is not None:
            try:
                if t["first_ts"] is None or ts < t["first_ts"]:
                    t["first_ts"] = ts
                if t["last_ts"] is None or ts >= t["last_ts"]:
                    t["last_ts"] = ts
            except Exception:
                pass
        t["total"] += 1
        if ev.get("ok"):
            t["ok_count"] += 1
        else:
            t["fail_count"] += 1
        st = str(ev.get("status", 0))
        t["status_counts"][st] = t["status_counts"].get(st, 0) + 1
        ch = ev.get("changed") or []
        if ch:
            t["changed_count"] += 1
            detail = ev.get("changed_detail") or {}
            changes.append({"ts": ts, "url": url, "name": t["name"], "changed": ch, "detail": detail,
                            "status": ev.get("status"), "sha256": ev.get("sha256")})
        t["latest"] = {"ts": ts, "status": ev.get("status"), "ok": bool(ev.get("ok")), "title": ev.get("title") or "",
                       "ms": ev.get("ms"), "error": ev.get("error") or ""}
    targets = []
    for url in agg:
        t = agg[url]
        t["availability_pct"] = round(100.0 * t["ok_count"] / t["total"], 1) if t["total"] else 0.0
        targets.append(t)
    targets.sort(key=lambda x: x["url"])
    changes.sort(key=lambda c: (c["ts"] is None, c["ts"] or 0, c["url"]))
    return targets, changes


def render_md(report):
    lines = ["# URL 巡检报告", ""]
    lines.append("- 历史文件: `%s`" % report["history"])
    lines.append("- 事件数: %d（跳过坏行 %d）" % (report["events"], report["skipped_lines"]))
    lines.append("- 目标数: %d，变更事件: %d" % (len(report["targets"]), len(report["changes"])))
    lines.append("")
    lines.append("## 目标可用率")
    lines.append("")
    if not report["targets"]:
        lines.append("（历史里没有事件）")
    else:
        lines.append("| URL | 名称 | 检查次数 | 可用率 | 最近状态 | 最近检查 | 状态码分布 | 变更次数 |")
        lines.append("|---|---|---:|---:|---|---|---|---:|")
        for t in report["targets"]:
            latest = t["latest"] or {}
            st = latest.get("status") or 0
            st_txt = ("%s %s" % (st, "OK" if latest.get("ok") else "FAIL")) if st else "无响应"
            sc = ", ".join("%s×%d" % (k, v) for k, v in sorted(t["status_counts"].items()))
            lines.append("| %s | %s | %d | %.1f%% | %s | %s | %s | %d |" % (
                t["url"], t["name"] or "-", t["total"], t["availability_pct"], st_txt,
                fmt_ts(t["last_ts"]) if t["last_ts"] is not None else "-", sc or "-", t["changed_count"]))
    lines.append("")
    lines.append("## 变更事件")
    lines.append("")
    if not report["changes"]:
        lines.append("（暂无内容变更）")
    else:
        for c in report["changes"]:
            pieces = []
            for f in c["changed"]:
                d = (c.get("detail") or {}).get(f) or {}
                pieces.append("%s: %s → %s" % (f, str(d.get("old"))[:40], str(d.get("new"))[:40]))
            who = c["url"] + ((" (" + c["name"] + ")") if c["name"] else "")
            lines.append("- %s %s：%s" % (fmt_ts(c["ts"]) if c["ts"] is not None else "-", who, "；".join(pieces) or ",".join(c["changed"])))
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="巡检报告：读 JSONL 历史，按 URL 汇总可用率/状态码分布/变更时间线（Markdown 或 JSON）",
                                 epilog="示例: watch_report.py --history watch_history.jsonl --out watch_report.md")
    ap.add_argument("--history", required=True, help="巡检历史 JSONL（watch_run / watch_loop 产生）")
    ap.add_argument("--out", default="", help="把 Markdown 报告写到该文件（可选）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg, rc=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return rc

    if not os.path.exists(a.history):
        return fail("历史文件不存在: %s" % a.history, 2)
    try:
        events, skipped = load_events(a.history)
    except OSError as e:
        return fail("读取历史失败: %s" % e, 2)
    targets, changes = aggregate(events)
    report = {"ok": True, "history": a.history, "events": len(events), "skipped_lines": skipped,
              "targets": targets, "changes": changes}
    md = render_md(report)
    if a.out:
        try:
            parent = os.path.dirname(os.path.abspath(a.out))
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(a.out, "w", encoding="utf-8") as f:
                f.write(md)
        except OSError as e:
            return fail("写报告失败: %s" % e, 2)
    if a.json:
        print(json.dumps(report, ensure_ascii=False, indent=1))
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())