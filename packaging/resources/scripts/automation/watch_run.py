#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_run.py — 定时巡检执行器（CTFkit · automation · 定时巡检，原创 stdlib）

按 watchlist.json（watch_config.py 生成）逐个巡检目标：
  * 复用 watch_url.probe() 取指纹（状态码 / 耗时 / 长度 / SHA-256 / title / Server）；
  * 与 watch_state.json 里上次指纹对比，输出 changed 字段；
  * 每轮每个目标追加一行事件到 --history（JSONL，给 watch_report.py / watch_notify.py / watch_trend.py 用）；
  * 更新 watch_state.json 的 last_run / fingerprint（给 watch_due.py / --due-only 用）。
--due-only 只巡检按 interval_min 已到期的目标（配合 watch_task.py / schedule_plan.py 生成的定时任务使用）。
--now 可指定时间戳（秒）做确定性测试。

用法示例：
    python scripts/automation/watch_run.py --file watchlist.json --state watch_state.json --history watch_history.jsonl
    python scripts/automation/watch_run.py --file watchlist.json --due-only --json
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402
import watch_url as W  # noqa: E402


def run_once(watchlist_path, state_path, history_path, timeout=5.0, due_only=False, now=None, write_history=True, save_state=True):
    """跑一轮巡检，返回 payload dict；出错（文件读写/格式）抛 ValueError/OSError 由调用方处理。"""
    targets = C.load_watchlist(watchlist_path)
    state = C.load_json(state_path, "状态文件", required=False) or {"version": 1, "targets": {}}
    if not isinstance(state.get("targets"), dict):
        raise ValueError("状态文件格式不对：需要 {\"targets\": {...}}")
    now_ts = int(now) if now is not None else int(time.time())
    results, skipped = [], 0
    for t in targets:
        if not isinstance(t, dict):
            continue
        url = str(t.get("url") or "").strip()
        if not url:
            continue
        try:
            interval = float(t.get("interval_min") or 5)
        except Exception:
            interval = 5.0
        if interval <= 0:
            interval = 5.0
        st = state["targets"].get(url) or {}
        last = st.get("last_run")
        if due_only and last is not None:
            try:
                if now_ts < float(last) + interval * 60.0:
                    skipped += 1
                    continue
            except Exception:
                pass
        res = W.probe(url, timeout=timeout)
        fp = W.fingerprint(res)
        prev = st.get("fingerprint") or {}
        first = not bool(prev)
        changed = [] if first else [k for k in W.FP_FIELDS if prev.get(k) != fp.get(k)]
        detail = {k: {"old": prev.get(k), "new": fp.get(k)} for k in changed}
        ev = {"ts": now_ts, "url": url, "name": t.get("name") or "", "ok": res["ok"], "status": res["status"],
              "ms": res["ms"], "length": res["length"], "sha256": fp["sha256"], "title": fp["title"],
              "server": fp["server"], "error": res["error"], "first": first, "changed": changed,
              "changed_detail": detail}
        results.append(ev)
        state["targets"][url] = {"last_run": now_ts, "interval_min": interval, "fingerprint": fp,
                                 "last_status": res["status"], "last_ok": res["ok"]}
    if save_state:
        state["version"] = state.get("version", 1) if isinstance(state.get("version", 1), int) else 1
        state["updated"] = now_ts
        C.save_json_atomic(state_path, state)
    if write_history and results:
        parent = os.path.dirname(os.path.abspath(history_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(history_path, "a", encoding="utf-8") as f:
            for ev in results:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    ok_count = sum(1 for r in results if r["ok"])
    changed_count = sum(1 for r in results if r["changed"])
    return {"ok": ok_count == len(results), "now": now_ts, "checked": len(results), "skipped_not_due": skipped,
            "ok_count": ok_count, "changed_count": changed_count, "results": results}


def fmt_event(r):
    tag = "OK " if r["ok"] else ("ERR" if not r["status"] else "BAD")
    s = "[%s] %-40s %-4s %5dms %8dB sha=%s" % (tag, r["url"], (str(r["status"]) if r["status"] else "-"), r["ms"], r["length"],
                                               (r["sha256"][:12] or "-"))
    notes = []
    if r["first"]:
        notes.append("首次")
    if r["changed"]:
        notes.append("变更:" + ",".join(r["changed"]))
    if r["error"]:
        notes.append("错误:" + r["error"][:60])
    if notes:
        s += "  [" + "; ".join(notes) + "]"
    return s


def main():
    ap = argparse.ArgumentParser(description="定时巡检执行器：按清单巡检全部/到期目标，对比上次指纹，追加历史并更新状态",
                                 epilog="示例: watch_run.py --file watchlist.json --history watch_history.jsonl")
    ap.add_argument("--file", default="watchlist.json", help="巡检清单 JSON（默认 watchlist.json）")
    ap.add_argument("--state", default="watch_state.json", help="状态 JSON（默认 watch_state.json）")
    ap.add_argument("--history", default="watch_history.jsonl", help="历史事件 JSONL（默认 watch_history.jsonl）")
    ap.add_argument("--timeout", type=float, default=5.0, help="单个请求超时秒数（默认 5）")
    ap.add_argument("--due-only", action="store_true", help="只巡检已到期的目标（按 interval_min）")
    ap.add_argument("--now", default="", help="当前时间戳（秒，可选）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()
    try:
        now = float(a.now) if str(a.now).strip() != "" else None
    except Exception:
        msg = "--now 需要是 Unix 时间戳（秒）"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        payload = run_once(a.file, a.state, a.history, timeout=a.timeout, due_only=a.due_only, now=now)
    except (ValueError, OSError) as e:
        msg = "巡检失败: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        lines = [fmt_event(r) for r in payload["results"]]
        lines.append("[巡检] 检查 %d 个，正常 %d，变更 %d，未到期跳过 %d" % (
            payload["checked"], payload["ok_count"], payload["changed_count"], payload["skipped_not_due"]))
        print("\n".join(lines))
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())