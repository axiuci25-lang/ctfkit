#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_trend.py — 巡检历史趋势（CTFkit · automation · 定时巡检，原创 stdlib）

读 watch_history.jsonl，按 URL 汇总趋势（和 watch_report.py 的可用率/状态码统计口径一致）：
  * 检查次数 / 可用率 / 平均耗时 ms / 变更次数；
  * status_sequence：最近 --last 条状态码序列（默认 20，便于一眼看 200→500 抖动）；
  * trend：把该 URL 的事件按数量对半切，比较前半可用率与后半可用率：
      second - first > 0 → improving，< 0 → declining，= 0 → stable（不足 2 条也 stable），并给 split_delta。
坏行自动跳过并计数；历史缺失/读不了 → {"ok": false, "error": ...} 退出 2；空历史 ok=true。

用法示例：
    python scripts/automation/watch_trend.py --history watch_history.jsonl
    python scripts/automation/watch_trend.py --history watch_history.jsonl --last 10 --json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402


def aggregate_trend(events, last=20):
    """纯函数：events（history 事件列表）→ 按 URL 的趋势列表（按 url 排序）。"""
    by = {}
    for ev in events:
        if not isinstance(ev, dict):
            continue
        url = ev.get("url")
        if not url:
            continue
        by.setdefault(url, []).append(ev)
    out = []
    for url in sorted(by):
        evs = by[url]
        n = len(evs)
        oks = [bool(e.get("ok")) for e in evs]
        ok_count = sum(1 for x in oks if x)
        availability = round(100.0 * ok_count / n, 1) if n else 0.0
        ms_vals = []
        for e in evs:
            v = e.get("ms")
            if isinstance(v, (int, float)):
                ms_vals.append(float(v))
        avg_ms = round(sum(ms_vals) / len(ms_vals), 1) if ms_vals else 0.0
        change_count = sum(1 for e in evs if e.get("changed"))
        # 对半趋势：前半 vs 后半可用率
        half = n // 2
        if n >= 2 and half >= 1:
            first_ok = sum(1 for x in oks[:half] if x)
            second_ok = sum(1 for x in oks[half:] if x)
            first_av = 100.0 * first_ok / half
            second_av = 100.0 * second_ok / (n - half)
            delta = round(second_av - first_av, 1)
            trend = "improving" if delta > 0 else ("declining" if delta < 0 else "stable")
        else:
            delta, trend = 0.0, "stable"
        status_seq = []
        for e in evs[-max(1, last):]:
            try:
                status_seq.append(int(e.get("status") or 0))
            except Exception:
                status_seq.append(0)
        latest = evs[-1]
        out.append({"url": url, "name": next((e.get("name") for e in reversed(evs) if e.get("name")), ""),
                    "total": n, "ok_count": ok_count, "fail_count": n - ok_count, "availability_pct": availability,
                    "avg_ms": avg_ms, "change_count": change_count, "trend": trend, "split_delta": delta,
                    "status_sequence": status_seq,
                    "latest": {"ts": latest.get("ts"), "status": latest.get("status") or 0, "ok": bool(latest.get("ok"))}})
    return out


def main():
    ap = argparse.ArgumentParser(description="巡检历史趋势：按 URL 汇总可用率/平均耗时/变更次数/最近状态序列与前半后半趋势",
                                 epilog="示例: watch_trend.py --history watch_history.jsonl --json")
    ap.add_argument("--history", required=True, help="巡检历史 JSONL（watch_run / watch_loop 产生）")
    ap.add_argument("--last", default="20", help="status_sequence 最多保留最近多少条（默认 20）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    try:
        last = int(float(a.last))
        if last < 1:
            raise ValueError()
    except Exception:
        return fail("--last 需要是 >= 1 的整数")
    if not os.path.exists(a.history):
        return fail("历史文件不存在: %s" % a.history)
    try:
        events, skipped = C.load_history(a.history)
    except OSError as e:
        return fail("读取历史失败: %s" % e)
    targets = aggregate_trend(events, last=last)
    payload = {"ok": True, "history": a.history, "events": len(events), "skipped_lines": skipped, "targets": targets}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        lines = ["[巡检趋势] %s：%d 条事件（坏行 %d），%d 个目标" % (a.history, len(events), skipped, len(targets))]
        for t in targets:
            lines.append("  · %-40s 次数=%d 可用率=%.1f%% 平均耗时=%.1fms 变更=%d 趋势=%s(%+.1f) 最近状态=%s" % (
                t["url"], t["total"], t["availability_pct"], t["avg_ms"], t["change_count"], t["trend"],
                t["split_delta"], " ".join(str(x) or "-" for x in t["status_sequence"][-10:])))
        print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())