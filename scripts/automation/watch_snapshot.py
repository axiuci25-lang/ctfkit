#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_snapshot.py — 巡检状态/历史管理（CTFkit · automation · 定时巡检，原创 stdlib）

管理 watch_run.py 产生的 watch_state.json 与 watch_history.jsonl：
  --summary（默认）   列出状态里每个目标（最近时间/状态/间隔/指纹 sha 前 12 位）+ 历史事件/坏行数量；
  --reset URL         清掉状态里该 URL 的 last_run/fingerprint（下次巡检会 first=true 重新建基线，不误报变更）；
  --prune-history     配合 --max-events N（默认 100）：历史只保留最近 N 条有效事件并原子重写文件，报告删了多少条。
一次只做一件事；参数非法/文件缺失/URL 不存在 → {"ok": false, "error": ...} 退出 2。

用法示例：
    python scripts/automation/watch_snapshot.py --summary
    python scripts/automation/watch_snapshot.py --reset http://127.0.0.1:8899/
    python scripts/automation/watch_snapshot.py --prune-history --max-events 50 --json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402


def summarize(state_path, history_path):
    state_exists = os.path.isfile(state_path)
    targets = []
    state_updated = None
    if state_exists:
        state = C.load_json(state_path, "状态文件", required=False) or {}
        if not isinstance(state.get("targets"), dict):
            raise ValueError("状态文件格式不对：需要 {\"targets\": {...}}")
        state_updated = state.get("updated")
        for url, st in state["targets"].items():
            if not isinstance(st, dict):
                continue
            fp = st.get("fingerprint") if isinstance(st.get("fingerprint"), dict) else {}
            targets.append({"url": url, "last_run": st.get("last_run"), "last_status": st.get("last_status", fp.get("status")),
                            "last_ok": st.get("last_ok"), "interval_min": st.get("interval_min"),
                            "sha256": (fp.get("sha256") or "")[:12], "fingerprint_fields": sorted(fp.keys())})
    hist_exists = os.path.isfile(history_path)
    events, skipped = (C.load_history(history_path) if hist_exists else ([], 0))
    targets.sort(key=lambda t: str(t["url"]))
    return {"ok": True, "action": "summary", "state": state_path, "history": history_path,
            "state_exists": state_exists, "history_exists": hist_exists, "state_updated": state_updated,
            "target_count": len(targets), "targets": targets,
            "history_events": len(events), "history_skipped": skipped}


def reset_target(state_path, url):
    if not os.path.isfile(state_path):
        raise ValueError("状态文件不存在: %s" % state_path)
    state = C.load_json(state_path, "状态文件")
    if not isinstance(state.get("targets"), dict):
        raise ValueError("状态文件格式不对：需要 {\"targets\": {...}}")
    if url not in state["targets"]:
        raise KeyError("状态里没有这个 URL: %s" % url)
    state["targets"].pop(url, None)
    C.save_json_atomic(state_path, state)
    return {"ok": True, "action": "reset", "state": state_path, "removed": url, "count": len(state["targets"])}


def prune_history(history_path, max_events):
    if not os.path.isfile(history_path):
        raise ValueError("历史文件不存在: %s" % history_path)
    events, skipped = C.load_history(history_path)
    removed = max(0, len(events) - max_events)
    kept = events[-max_events:] if len(events) > max_events else events
    if removed > 0:
        tmp = history_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for ev in kept:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        os.replace(tmp, history_path)
    return {"ok": True, "action": "prune_history", "history": history_path, "before": len(events),
            "kept": len(kept), "removed": removed, "skipped_lines": skipped}


def main():
    ap = argparse.ArgumentParser(description="巡检状态/历史管理：--summary 概览 / --reset URL 清基线 / --prune-history --max-events N 截断历史",
                                 epilog="示例: watch_snapshot.py --summary --json")
    ap.add_argument("--state", default="watch_state.json", help="状态 JSON（默认 watch_state.json）")
    ap.add_argument("--history", default="watch_history.jsonl", help="历史事件 JSONL（默认 watch_history.jsonl）")
    ap.add_argument("--summary", action="store_true", help="列出状态目标与历史统计（默认动作）")
    ap.add_argument("--reset", default="", help="清除状态里该 URL 的 last_run/fingerprint（传 URL）")
    ap.add_argument("--prune-history", action="store_true", help="历史只保留最近 --max-events 条有效事件")
    ap.add_argument("--max-events", default="100", help="--prune-history 保留条数（默认 100）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    actions = int(bool(a.reset)) + int(bool(a.prune_history)) + int(bool(a.summary))
    if actions > 1:
        return fail("--summary / --reset / --prune-history 只能选一个")
    try:
        if a.reset:
            payload = reset_target(a.state, a.reset.strip())
        elif a.prune_history:
            try:
                mx = int(float(a.max_events))
                if mx < 1:
                    raise ValueError()
            except Exception:
                return fail("--max-events 需要是 >= 1 的整数")
            payload = prune_history(a.history, mx)
        else:
            payload = summarize(a.state, a.history)
    except KeyError as e:
        return fail(e.args[0] if e.args else str(e))
    except (ValueError, OSError) as e:
        return fail("操作失败: %s" % e)

    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        if payload["action"] == "summary":
            lines = ["[状态概览] 状态: %s（%s），历史: %s（%s）" % (
                payload["state"], "有" if payload["state_exists"] else "无",
                payload["history"], "有" if payload["history_exists"] else "无")]
            lines.append("  状态目标 %d 个，历史事件 %d 条（坏行 %d）" % (payload["target_count"], payload["history_events"], payload["history_skipped"]))
            for t in payload["targets"]:
                lines.append("  · %-40s 最近状态=%s 最近巡检=%s 间隔=%s 分钟 sha=%s" % (
                    t["url"], t["last_status"], t["last_run"], t["interval_min"], t["sha256"] or "-"))
            print("\n".join(lines))
        elif payload["action"] == "reset":
            print("[重置] 已清除 %s 的状态（剩 %d 个目标）；下次巡检会 first=true 重新建基线" % (payload["removed"], payload["count"]))
        else:
            print("[裁剪历史] %s：原有 %d 条，保留 %d 条，删除 %d 条（跳过坏行 %d）" % (
                payload["history"], payload["before"], payload["kept"], payload["removed"], payload["skipped_lines"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())