#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""log_rotate.py — 日志文件轮转（CTFkit · automation · 运维/自愈 · v1.10.0）

当日志文件大于 --max-kb 时轮转：file → file.1、file.1 → file.2 … 只保留最近 --keep 份，更老的删除。
默认干跑只输出计划，加 --apply 才真的改名/删除。没超过阈值时什么也不做（幂等）。

用法：
    python scripts/automation/log_rotate.py --file watch_tick.log --max-kb 512 --keep 3
    python scripts/automation/log_rotate.py --file watch_tick.log --max-kb 512 --keep 3 --apply --json
"""
import argparse
import json
import os
import sys

import _ops_common as C


def plan_rotate(path, max_bytes, keep):
    if not os.path.isfile(path):
        return {"needed": False, "reason": "file_missing", "size": 0, "actions": []}
    size = os.path.getsize(path)
    if size <= max_bytes:
        return {"needed": False, "reason": "below_threshold", "size": size, "actions": []}
    actions = []
    # 超出 keep 的最老备份直接删除
    for i in range(keep, 0, -1):
        old = "%s.%d" % (path, i)
        if i == keep and os.path.isfile(old):
            actions.append({"action": "remove", "path": old})
    for i in range(keep - 1, 0, -1):
        src = "%s.%d" % (path, i)
        dst = "%s.%d" % (path, i + 1)
        if os.path.isfile(src):
            actions.append({"action": "move", "from": src, "to": dst})
    actions.append({"action": "move", "from": path, "to": "%s.1" % path})
    return {"needed": True, "reason": "size_exceeded", "size": size, "actions": actions}


def apply_actions(actions):
    done = []
    for act in actions:
        if act["action"] == "remove":
            try:
                if os.path.isfile(act["path"]):
                    os.remove(act["path"])
                    done.append({"action": "removed", "path": act["path"]})
            except OSError as e:
                done.append({"action": "error", "path": act["path"], "error": str(e)})
        elif act["action"] == "move":
            try:
                if os.path.isfile(act["from"]):
                    os.replace(act["from"], act["to"])
                    done.append({"action": "moved", "from": act["from"], "to": act["to"]})
            except OSError as e:
                done.append({"action": "error", "from": act["from"], "error": str(e)})
    return done


def main():
    ap = argparse.ArgumentParser(description="日志文件轮转：超过阈值时 file→file.1…，保留最近 N 份；默认干跑")
    ap.add_argument("--file", required=True, help="日志文件路径")
    ap.add_argument("--max-kb", type=float, default=1024.0, help="超过多大开始轮转（KB，默认 1024）")
    ap.add_argument("--keep", type=int, default=3, help="保留备份份数（默认 3，至少 1）")
    ap.add_argument("--apply", action="store_true", help="真的执行轮转（不加只打印计划）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def err(msg):
        obj = {"ok": False, "error": msg}
        print(json.dumps(obj, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    if a.keep < 1:
        return err("--keep 至少为 1")
    if a.max_kb <= 0:
        return err("--max-kb 必须大于 0")
    max_bytes = int(a.max_kb * 1024)
    plan = plan_rotate(a.file, max_bytes, a.keep)
    executed = []
    if a.apply and plan["needed"]:
        executed = apply_actions(plan["actions"])
        failed = [x for x in executed if x["action"] == "error"]
        result = {"ok": not failed, "file": os.path.abspath(a.file) if os.path.exists(a.file) else a.file,
                  "size": plan["size"], "max_bytes": max_bytes, "keep": a.keep, "needed": True,
                  "applied": True, "plan": plan["actions"], "executed": executed}
        if a.json:
            C.json_print(result)
        else:
            print("[日志轮转] %s（%s > %s）已执行 %d 个动作" % (a.file, C.human_size(plan["size"]), C.human_size(max_bytes), len(executed)))
            for e in executed:
                print("  %s %s" % (e["action"], e.get("to") or e.get("path")))
            if failed:
                print("  ⚠ 有 %d 个动作失败" % len(failed))
        return 0 if not failed else 1
    result = {"ok": True, "file": os.path.abspath(a.file) if os.path.exists(a.file) else a.file,
              "size": plan["size"], "max_bytes": max_bytes, "keep": a.keep,
              "needed": plan["needed"], "reason": plan["reason"], "applied": False,
              "plan": plan["actions"], "executed": []}
    if a.json:
        C.json_print(result)
    else:
        if not plan["needed"]:
            if plan["reason"] == "file_missing":
                print("[日志轮转] 文件不存在，无需轮转：%s" % a.file)
            else:
                print("[日志轮转] %s 当前 %s ≤ 阈值 %s，无需轮转" % (a.file, C.human_size(plan["size"]), C.human_size(max_bytes)))
        else:
            print("[日志轮转] 干跑：%s 当前 %s > 阈值 %s，计划 %d 个动作：" % (a.file, C.human_size(plan["size"]), C.human_size(max_bytes), len(plan["actions"])))
            for act in plan["actions"]:
                if act["action"] == "remove":
                    print("  remove %s" % act["path"])
                else:
                    print("  move   %s → %s" % (act["from"], act["to"]))
            print("  （未修改文件；确认后加 --apply）")
    return 0


if __name__ == "__main__":
    sys.exit(main())