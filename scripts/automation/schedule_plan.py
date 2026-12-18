#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""schedule_plan.py — 定时任务计划生成器（Windows schtasks / Linux crontab 命令文本）（CTFkit · 自动化方向原创）

只生成「怎么写计划任务」的命令行，不真的注册/修改系统计划任务（安全：不碰系统状态）。
  --every  5min / hourly / daily / weekly
  --at     每天/每周的几点几分（HH:MM，默认 09:00），仅 daily/weekly 用
  --os     windows / linux / both（默认 both）

用法示例：
    python scripts/automation/schedule_plan.py --command "python scripts/automation/run_report.py --out E:\\report.md" --every daily --at 09:00
    python scripts/automation/schedule_plan.py --command "python watch.py" --every 5min --os linux --json
"""
import argparse
import json
import sys

# 星期几 → Windows (/D) 与 cron 字段
DOW = {"mon": ("MON", 1), "tue": ("TUE", 2), "wed": ("WED", 3), "thu": ("THU", 4), "fri": ("FRI", 5), "sat": ("SAT", 6), "sun": ("SUN", 0)}


def build(command: str, every: str, at: str, name: str, dow: str):
    hh, mm = (at.split(":") + ["0", "0"])[:2]
    hh, mm = int(hh), int(mm)
    win_cmd = 'schtasks /Create /TN "%s" /TR "%s"' % (name, command.replace('"', '\\"'))
    if every == "5min":
        win_cmd += " /SC MINUTE /MO 5"
        cron = "*/5 * * * * " + command
    elif every == "hourly":
        win_cmd += " /SC HOURLY"
        cron = "0 * * * * " + command
    elif every == "daily":
        win_cmd += " /SC DAILY /ST %02d:%02d" % (hh, mm)
        cron = "%d %d * * * %s" % (mm, hh, command)
    else:  # weekly
        wd, cw = DOW[dow.lower()]
        win_cmd += " /SC WEEKLY /D %s /ST %02d:%02d" % (wd, hh, mm)
        cron = "%d %d * * %d %s" % (mm, hh, cw, command)
    return win_cmd, cron


def main():
    ap = argparse.ArgumentParser(description="定时任务计划生成器：输出 Windows schtasks 与 Linux crontab 的命令文本（不修改系统）",
                                 epilog="示例: schedule_plan.py --command \"python run_report.py\" --every daily --at 09:00")
    ap.add_argument("--command", required=True, help="要定时执行的命令")
    ap.add_argument("--every", choices=["5min", "hourly", "daily", "weekly"], default="daily")
    ap.add_argument("--at", default="09:00", help="HH:MM（daily/weekly 用，默认 09:00）")
    ap.add_argument("--dow", choices=list(DOW), default="mon", help="weekly 时星期几（默认 mon）")
    ap.add_argument("--name", default="ctfkit-job", help="Windows 任务名（默认 ctfkit-job）")
    ap.add_argument("--os", choices=["windows", "linux", "both"], default="both")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        hh, mm = a.at.split(":")
        assert 0 <= int(hh) < 24 and 0 <= int(mm) < 60
    except Exception:
        msg = "--at 要写成 HH:MM（00:00–23:59）"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    win_cmd, cron = build(a.command, a.every, a.at, a.name, a.dow)
    lines = []
    if a.os in ("windows", "both"):
        lines += ["[Windows · 管理员 PowerShell/CMD 里粘贴]", "  " + win_cmd,
                  "[Windows · 查看/删除]", '  schtasks /Query /TN "%s"' % a.name, '  schtasks /Delete /TN "%s" /F' % a.name]
    if a.os in ("linux", "both"):
        lines += ["[Linux · crontab -e 里加一行]", "  " + cron,
                  "[Linux · 查看]  crontab -l"]
    lines.append("[说明] 本工具只生成命令文本，不会替你注册计划任务；确认命令能手动跑通后再粘贴。")
    payload = {"ok": True, "every": a.every, "windows": win_cmd, "cron": cron, "os": a.os}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())