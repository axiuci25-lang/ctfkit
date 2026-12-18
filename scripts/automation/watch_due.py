#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_due.py — 到期巡检判定（CTFkit · automation · 定时巡检，原创 stdlib）

读 watchlist（watch_config.py 生成）与巡检状态 watch_state.json（watch_run.py 生成），按每个目标的
interval_min 判断「现在该巡检谁」：last_run 为空 → 到期；now >= last_run + interval_min*60 → 到期。
--now 可指定时间戳（秒）做确定性测试/演练。

用法示例：
    python scripts/automation/watch_due.py --file watchlist.json --state watch_state.json --now 1700000000 --json
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402


load_json = C.load_json


def compute_due(targets, state_targets, now):
    due, waiting = [], []
    for t in targets:
        url = str(t.get("url") or "")
        if not url:
            continue
        try:
            interval = float(t.get("interval_min") or 5)
        except Exception:
            interval = 5.0
        if interval <= 0:
            interval = 5.0
        st = state_targets.get(url) if isinstance(state_targets, dict) else None
        last = st.get("last_run") if isinstance(st, dict) else None
        row = {"url": url, "name": t.get("name") or "", "interval_min": interval, "last_run": last}
        if last is None:
            row["due_at"] = None
            row["reason"] = "从未巡检"
            row["overdue_s"] = None
            due.append(row)
            continue
        try:
            due_at = float(last) + interval * 60.0
        except Exception:
            row["due_at"] = None
            row["reason"] = "last_run 非法"
            due.append(row)
            continue
        row["due_at"] = int(due_at)
        if now >= due_at:
            row["reason"] = "已到期"
            row["overdue_s"] = int(now - due_at)
            due.append(row)
        else:
            row["reason"] = "未到期"
            row["next_in_s"] = int(due_at - now)
            waiting.append(row)
    return due, waiting


def main():
    ap = argparse.ArgumentParser(description="到期巡检判定：读 watchlist + watch_state，按 interval_min 算出到期/等待中的目标",
                                 epilog="示例: watch_due.py --file watchlist.json --state watch_state.json --json")
    ap.add_argument("--file", default="watchlist.json", help="巡检清单 JSON（默认 watchlist.json）")
    ap.add_argument("--state", default="watch_state.json", help="巡检状态 JSON（默认 watch_state.json，缺失视为从未巡检）")
    ap.add_argument("--now", default="", help="当前时间戳（秒，可选；默认系统时间）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()
    try:
        now = float(a.now) if str(a.now).strip() != "" else time.time()
    except Exception:
        msg = "--now 需要是 Unix 时间戳（秒）"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        wl = load_json(a.file, "清单文件")
        targets = wl.get("watchlist")
        if not isinstance(targets, list):
            raise ValueError("清单缺少 watchlist 数组")
        state = load_json(a.state, "状态文件", required=False) or {"targets": {}}
        state_targets = state.get("targets") if isinstance(state.get("targets"), dict) else {}
    except (ValueError, OSError) as e:
        msg = "读取失败: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    due, waiting = compute_due(targets, state_targets, now)
    payload = {"ok": True, "now": now, "total": len(due) + len(waiting), "due_count": len(due),
               "waiting_count": len(waiting), "due": due, "waiting": waiting}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        lines = ["[到期判定] now=%s 目标 %d 个：到期 %d，等待 %d" % (int(now), payload["total"], len(due), len(waiting))]
        for r in due:
            lines.append("  [到期] %-40s %s（间隔 %g 分钟，%s）" % (r["url"], r.get("reason", ""), r["interval_min"],
                                                             ("超时 %ds" % r["overdue_s"]) if r.get("overdue_s") is not None else "从未巡检"))
        for r in waiting:
            lines.append("  [等待] %-40s 还有 %ds 到期（间隔 %g 分钟）" % (r["url"], r.get("next_in_s", 0), r["interval_min"]))
        print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())