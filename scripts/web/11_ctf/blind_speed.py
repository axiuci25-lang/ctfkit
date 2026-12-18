#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
"""
盲注测速 —— 先算清"这一趟要多久"，再决定值不值得跑
------------------------------------------------------------------
盲注的代价是请求数：一个字符串 N 字符，线性猜要 N×95 次，二分只要 N×7 次。
本脚本实测你的目标每次请求多快、抖动多大，然后算出几种策略的真实耗时。
不做任何真实注入，纯粹测网络与判据的稳定性。
"""
import argparse, statistics, time

def main():
    ap = argparse.ArgumentParser(
        description="盲注测速：量请求耗时与抖动，估算不同策略取一个 flag 要多久。",
        epilog="例：python 11_ctf/blind_speed.py --url \"http://t/item?id=1\" --param id --len 32")
    ap.add_argument("--url", required=True, help="目标 URL（带参数）")
    ap.add_argument("--param", help="参数名")
    ap.add_argument("--sleep", type=float, default=1.0, help="时间盲注用的 sleep 秒数，默认 1")
    ap.add_argument("--len", type=int, default=32, help="flag 长度估算，默认 32")
    ap.add_argument("--repeat", type=int, default=10, help="每种测几次，默认 10")
    ap.add_argument("--header", action="append", help="附加请求头")
    ap.add_argument("--cookie", help="Cookie")
    ap.add_argument("--timeout", type=float, default=15, help="超时秒数")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    hd = {}
    for h in (a.header or []):
        if ":" in h:
            k, v = h.split(":", 1)
            hd[k.strip()] = v.strip()
    if a.cookie:
        hd["Cookie"] = a.cookie

    info("测速：%d 次裸请求" % a.repeat)
    times = []
    for _ in range(a.repeat):
        r = http(a.url, headers=hd, timeout=a.timeout)
        if r.status == 0:
            die("目标连不上")
        times.append(r.elapsed)
    avg = statistics.mean(times)
    sd = statistics.pstdev(times) if len(times) > 1 else 0
    lo, hi = min(times), max(times)
    ok("平均 %.0f ms，抖动 ±%.0f ms，区间 %.0f ~ %.0f ms" % (avg * 1000, sd * 1000, lo * 1000, hi * 1000))

    # 时间盲注的判据余量
    gap = a.sleep
    safe = sd * 4
    verdict = "余量充足" if gap > safe else "余量危险（抖动比 sleep 还大，会误判）"

    print()
    rows = []
    for name, per_char in [("线性猜(95 次/字符)", 95), ("二分(7 次/字符)", 7),
                           ("二分+位运算(6 次/字符)", 6), ("字典命中(平均 48 次)", 48)]:
        for mode, mult in [("布尔", 1), ("时间", 1 + gap / max(avg, 0.001))]:
            total = per_char * a.len * avg * mult
            rows.append([name, mode, per_char * a.len, "%.0f 秒" % total if total < 120
                         else "%.1f 分钟" % (total / 60) if total < 7200 else "%.1f 小时" % (total / 3600)])
    table(rows, ["策略", "类型", "总请求数", "预计耗时"])
    print()
    info("时间盲注判据：sleep %.1fs，实测抖动 ±%.0fms → %s" % (gap, sd * 1000, verdict))
    if sd * 4 > gap:
        warn("抖动太大。建议：① 加大 sleep ② 每条件打两次取中位 ③ 先在 05_time/time_calibrate.py 里定阈值")
    if a.len * 7 * avg > 300:
        warn("纯盲注太慢（%d 字符要 %.0f 分钟）。优先找 UNION/报错路线，或考虑并发+二分" % (
            a.len, a.len * 7 * avg / 60))
    else:
        ok("速度可以接受，直接跑 04_bool/bool_engine.py 或 05_time/time_engine.py")
    if a.json:
        json_out({"url": a.url, "avg_ms": round(avg * 1000, 1), "sd_ms": round(sd * 1000, 1),
                  "min_ms": round(lo * 1000, 1), "max_ms": round(hi * 1000, 1),
                  "sleep": gap, "verdict": verdict,
                  "estimates": [{"strategy": r[0], "type": r[1], "requests": r[2], "eta": r[3]} for r in rows]})

if __name__ == "__main__":
    main()
