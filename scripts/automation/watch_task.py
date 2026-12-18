#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_task.py — 巡检定时任务命令生成（CTFkit · automation · 定时巡检，原创 stdlib）

只生成「怎么把定时巡检挂到系统计划任务」的命令文本，不真的注册/修改系统任务（安全：不碰系统状态）：
  * tick_cmd：每轮真正要跑的命令 —— watch_run.py --due-only --json（按清单各自 interval_min 判断到期，未到期自动跳过）；
  * tick_cmd_notify：tick_cmd 之后再接 watch_notify.py --run-notify --beep（每次跑完发一条摘要，无变更会说无变更）；
  * windows_schtasks：schtasks /Create … /SC MINUTE /MO {every-min} 的命令 + 查询/删除命令；
  * linux_cron：crontab 一行（*/N * * * *）并带日志重定向；
  * targets：清单里每个目标的 name/url/interval_min（读 --file；清单缺失/格式坏 → rc 2）。
--every-min 需为 1–1440 的整数（默认 1）。

用法示例：
    python scripts/automation/watch_task.py --file watchlist.json --every-min 1
    python scripts/automation/watch_task.py --file watchlist.json --json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402


def build_plan(file, state, history, every_min, notify=False):
    tick = "python scripts/automation/watch_run.py --file %s --state %s --history %s --due-only --json" % (file, state, history)
    notify_part = " && python scripts/automation/watch_notify.py --history %s --run-notify --beep" % history
    tick_notify = tick + notify_part
    chosen = tick_notify if notify else tick
    win_create = 'schtasks /Create /TN "ctfkit-watch" /TR "cmd /c %s" /SC MINUTE /MO %d' % (chosen.replace('"', '\\"'), every_min)
    cron = "*/%d * * * * cd /d %%CTFKIT%% && %s >> watch_tick.log 2>&1" % (every_min, chosen)
    return {"tick_cmd": tick, "tick_cmd_notify": tick_notify, "recommended_cmd": chosen,
            "windows_schtasks": win_create,
            "windows_query": 'schtasks /Query /TN "ctfkit-watch"',
            "windows_delete": 'schtasks /Delete /TN "ctfkit-watch" /F',
            "linux_cron": cron,
            "note": "本工具只生成命令文本，不注册系统计划任务；把目录换成 ctfkit 工程目录、确认 python 可用后再粘贴执行。"
                    "Windows 的 /TR 里 cd 到工程目录可用：cmd /c cd /d C:\\path\\to\\ctfkit && 你的命令。"}


def main():
    ap = argparse.ArgumentParser(description="巡检定时任务命令生成：输出每分钟跑 watch_run --due-only 的 schtasks / crontab 命令，并列出清单目标",
                                 epilog="示例: watch_task.py --file watchlist.json --every-min 1 --json")
    ap.add_argument("--file", default="watchlist.json", help="巡检清单 JSON（默认 watchlist.json）")
    ap.add_argument("--state", default="watch_state.json", help="状态 JSON（默认 watch_state.json）")
    ap.add_argument("--history", default="watch_history.jsonl", help="历史事件 JSONL（默认 watch_history.jsonl）")
    ap.add_argument("--every-min", default="1", help="计划任务触发间隔分钟（默认 1，1–1440）")
    ap.add_argument("--notify", action="store_true", help="推荐命令里附带 watch_notify --run-notify --beep")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    try:
        every_min = int(float(a.every_min))
        if not (1 <= every_min <= 1440):
            raise ValueError()
    except Exception:
        return fail("--every-min 需要是 1–1440 的整数")
    try:
        targets = C.load_watchlist(a.file)
    except (ValueError, OSError) as e:
        return fail("读取清单失败: %s" % e)
    rows = []
    for t in targets:
        if not isinstance(t, dict) or not t.get("url"):
            continue
        rows.append({"url": t.get("url"), "name": t.get("name") or "", "interval_min": t.get("interval_min", 5),
                     "expect_status": t.get("expect_status")})
    plan = build_plan(a.file, a.state, a.history, every_min, notify=a.notify)
    payload = {"ok": True, "file": a.file, "state": a.state, "history": a.history, "every_min": every_min,
               "target_count": len(rows), "targets": rows, **plan}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        lines = ["[巡检定时任务] 清单 %s：%d 个目标，触发间隔 %d 分钟" % (a.file, len(rows), every_min)]
        for t in rows:
            lines.append("  · %-40s 名称=%-10s 间隔=%s 分钟" % (t["url"], t["name"] or "-", t["interval_min"]))
        lines.append("[推荐每轮命令] " + plan["recommended_cmd"])
        lines.append("[不含通知版]   " + plan["tick_cmd"])
        lines.append("[Windows 创建] " + plan["windows_schtasks"])
        lines.append("[Windows 查询] " + plan["windows_query"])
        lines.append("[Windows 删除] " + plan["windows_delete"])
        lines.append("[Linux cron]   " + plan["linux_cron"])
        lines.append("[说明] " + plan["note"])
        print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())