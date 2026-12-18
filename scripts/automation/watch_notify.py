#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_notify.py — 巡检变更通知文案（CTFkit · automation · 定时巡检，原创 stdlib）

读 watch_history.jsonl（watch_run / watch_loop 产生），把「内容变更事件」与「最近失败事件」拼成一条通知文案：
  * title 默认「CTFkit 巡检」，--last 控制最多看最近多少条事件（默认 50）；
  * --run-notify 时再调用同目录 win_notify.py 把文案送桌面提醒（--beep 透传系统提示音；不会弹阻塞 MessageBox）；
  * 没有变更/失败也输出「无变更」文案，ok=true 退出 0；历史文件缺失/读不了 → {"ok": false, "error": ...} 退出 2。

用法示例：
    python scripts/automation/watch_notify.py --history watch_history.jsonl
    python scripts/automation/watch_notify.py --history watch_history.jsonl --run-notify --beep --json
"""
import argparse
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402


def fmt_ts(ts):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except Exception:
        return str(ts)


def load_history(path):
    return C.load_history(path)


def compose(events, title="CTFkit 巡检", max_items=5):
    """纯函数：把事件列表拼成 (title, message, change_count, failure_count)。"""
    changes = [e for e in events if e.get("changed")]
    failures = [e for e in events if not e.get("ok")]
    parts = []
    if changes:
        parts.append("有 %d 条内容变更：" % len(changes))
        for e in changes[-max_items:]:
            fields = ",".join(e.get("changed") or [])
            who = e.get("url", "") + (("（%s）" % e["name"]) if e.get("name") else "")
            parts.append("  · %s %s 字段: %s" % (fmt_ts(e.get("ts")), who, fields))
        if len(changes) > max_items:
            parts.append("  …其余 %d 条略" % (len(changes) - max_items))
    if failures:
        parts.append("有 %d 条失败/不可用：" % len(failures))
        for e in failures[-max_items:]:
            who = e.get("url", "") + (("（%s）" % e["name"]) if e.get("name") else "")
            why = e.get("error") or ("状态码 %s" % e.get("status", 0))
            parts.append("  · %s %s %s" % (fmt_ts(e.get("ts")), who, str(why)[:80]))
        if len(failures) > max_items:
            parts.append("  …其余 %d 条略" % (len(failures) - max_items))
    if not parts:
        parts.append("最近 %d 条巡检事件无变更、无失败。" % len(events))
    body = "\n".join(parts)
    return title, body, len(changes), len(failures)


def main():
    ap = argparse.ArgumentParser(description="巡检变更通知：读 watch_history.jsonl 拼通知文案（变更事件 + 失败事件），可选调用 win_notify 桌面提醒",
                                 epilog="示例: watch_notify.py --history watch_history.jsonl --run-notify --beep")
    ap.add_argument("--history", default="watch_history.jsonl", help="巡检历史 JSONL（默认 watch_history.jsonl）")
    ap.add_argument("--title", default="CTFkit 巡检", help="通知标题（默认 CTFkit 巡检）")
    ap.add_argument("--last", default="50", help="只看最近多少条事件（默认 50）")
    ap.add_argument("--max-items", default="5", help="每类最多列几条（默认 5）")
    ap.add_argument("--run-notify", action="store_true", help="调用 win_notify.py 发桌面提醒（打印，不弹窗）")
    ap.add_argument("--beep", action="store_true", help="配合 --run-notify：响系统提示音")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    try:
        last = int(float(a.last))
        max_items = int(float(a.max_items))
        if last < 1 or max_items < 1:
            raise ValueError()
    except Exception:
        return fail("--last / --max-items 需要是 >= 1 的整数")
    if not os.path.exists(a.history):
        return fail("历史文件不存在: %s" % a.history)
    try:
        events, bad = load_history(a.history)
    except OSError as e:
        return fail("读取历史失败: %s" % e)
    events = events[-last:]
    title, message, change_count, failure_count = compose(events, title=a.title, max_items=max_items)
    notified, beeped, notify_err = False, False, ""
    if a.run_notify:
        wn = os.path.join(os.path.dirname(os.path.abspath(__file__)), "win_notify.py")
        cmd = [sys.executable, wn, "--text", message.replace("\n", " ｜ ")[:1500], "--title", title, "--json"]
        if a.beep:
            cmd.append("--beep")
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
            j = json.loads(p.stdout) if p.stdout.strip() else {}
            notified = bool(j.get("ok")) and p.returncode == 0
            beeped = bool(j.get("beeped"))
            if not notified:
                notify_err = (p.stderr or p.stdout)[:160]
        except Exception as e:
            notify_err = "%s: %s" % (type(e).__name__, str(e))[:120]
    payload = {"ok": True, "history": a.history, "events": len(events), "skipped_lines": bad, "title": title,
               "message": message, "change_count": change_count, "failure_count": failure_count,
               "notified": notified, "beeped": beeped, "notify_error": notify_err}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        print("[通知·%s]\n%s" % (title, message))
        if a.run_notify:
            print("[桌面提醒] " + ("已发送" + ("（已响提示音）" if beeped else "") if notified else "发送失败: " + notify_err))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())