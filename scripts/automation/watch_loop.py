#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_loop.py — 定时循环巡检（CTFkit · automation · 定时巡检，原创 stdlib）

按 --interval 秒为周期、共 --count 轮，循环调用 watch_run.run_once()（读 watchlist / 写 state 与 history）。
  --interval 0 允许（测试/连跑用）；--count 必须 >= 1（要常驻请用系统计划任务 + schedule_plan.py，或自行把 count 设大）。
  --stop-on-change  任一轮发现内容变更就提前结束（stopped_early=true）。
  --now 指定首轮时间戳时，各轮逻辑时间 = now + i*interval（便于确定性测试；实际仍按 interval 睡眠）。

用法示例：
    python scripts/automation/watch_loop.py --file watchlist.json --interval 60 --count 5 --stop-on-change
    python scripts/automation/watch_loop.py --file watchlist.json --interval 0 --count 2 --json
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import watch_run as R  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="定时循环巡检：每 --interval 秒跑一轮 watch_run，共 --count 轮，汇总每轮结果",
                                 epilog="示例: watch_loop.py --file watchlist.json --interval 60 --count 5 --stop-on-change")
    ap.add_argument("--file", default="watchlist.json", help="巡检清单 JSON（默认 watchlist.json）")
    ap.add_argument("--state", default="watch_state.json", help="状态 JSON（默认 watch_state.json）")
    ap.add_argument("--history", default="watch_history.jsonl", help="历史事件 JSONL（默认 watch_history.jsonl）")
    ap.add_argument("--interval", default="60", help="轮次间隔秒数（默认 60，可为 0）")
    ap.add_argument("--count", default="1", help="总轮数（默认 1，必须 >= 1）")
    ap.add_argument("--timeout", type=float, default=5.0, help="单个请求超时秒数（默认 5）")
    ap.add_argument("--due-only", action="store_true", help="每轮只巡检到期目标")
    ap.add_argument("--stop-on-change", action="store_true", help="发现变更即停止（提前结束）")
    ap.add_argument("--now", default="", help="首轮时间戳（秒，可选）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    try:
        interval = float(a.interval)
        count_f = float(a.count)
    except Exception:
        return fail("--interval / --count 需要是数字")
    if not (interval >= 0):
        return fail("--interval 不能为负")
    if count_f != int(count_f) or int(count_f) < 1:
        return fail("--count 需要是 >= 1 的整数")
    count = int(count_f)
    if count > 100000:
        return fail("--count 过大（上限 100000）")
    try:
        base_now = float(a.now) if str(a.now).strip() != "" else None
    except Exception:
        return fail("--now 需要是 Unix 时间戳（秒）")

    per_round, changed_total, check_total, bad_total = [], 0, 0, 0
    stopped_early = False
    for i in range(count):
        rnow = (base_now + i * interval) if base_now is not None else None
        try:
            payload = R.run_once(a.file, a.state, a.history, timeout=a.timeout, due_only=a.due_only, now=rnow)
        except (ValueError, OSError) as e:
            return fail("第 %d 轮巡检失败: %s" % (i + 1, e))
        checked = payload["checked"]
        okc = payload["ok_count"]
        chg = payload["changed_count"]
        per_round.append({"round": i + 1, "at": payload["now"], "checked": checked, "ok_count": okc,
                          "changed_count": chg, "skipped_not_due": payload["skipped_not_due"], "ok": payload["ok"]})
        check_total += checked
        bad_total += (checked - okc)
        changed_total += chg
        if a.stop_on_change and chg > 0:
            stopped_early = i < count - 1
            break
        if i < count - 1 and interval > 0:
            time.sleep(interval)

    all_ok = all(r["ok"] for r in per_round)
    result = {"ok": all_ok, "rounds": len(per_round), "interval_s": interval, "checked_total": check_total,
              "unreachable_total": bad_total, "changed_total": changed_total, "stopped_early": stopped_early,
              "per_round": per_round}
    if a.json:
        print(json.dumps(result, ensure_ascii=False, indent=1))
    else:
        lines = ["[循环巡检] 共 %d 轮，间隔 %gs，检查 %d 次，不可用 %d，变更 %d%s" % (
            len(per_round), interval, check_total, bad_total, changed_total, "（因变更提前停止）" if stopped_early else "")]
        for r in per_round:
            lines.append("  第 %d 轮 @%d：检查 %d，正常 %d，变更 %d，跳过 %d → %s" % (
                r["round"], r["at"], r["checked"], r["ok_count"], r["changed_count"], r["skipped_not_due"], "OK" if r["ok"] else "有异常"))
        print("\n".join(lines))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())