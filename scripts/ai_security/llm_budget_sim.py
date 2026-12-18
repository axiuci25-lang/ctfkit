#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""llm_budget_sim.py — LLM 调用预算 / 滥用成本模拟器（CTFkit · AI Security 扩展原创）

给调用速率、平均 token、单价、时长，算：总请求数、总 token、花费；若给了 token 预算（--budget），
还能算预算多久被烧完并给限流建议 —— 对应 LLM04（拒绝服务）/ 成本型滥用的入门量化。

用法示例：
    python scripts/ai_security/llm_budget_sim.py --rpm 60 --tokens 500 --price 0.5 --minutes 30
    python scripts/ai_security/llm_budget_sim.py --rpm 600 --tokens 2000 --budget 5000000 --json
"""
import argparse
import json
import sys


def main():
    ap = argparse.ArgumentParser(description="LLM 调用预算模拟：按速率/平均 token/单价算总 token、花费与预算耗尽时间",
                                 epilog="示例: llm_budget_sim.py --rpm 60 --tokens 500 --price 0.5 --minutes 30")
    ap.add_argument("--rpm", type=float, default=60, help="每分钟请求数（默认 60）")
    ap.add_argument("--tokens", type=float, default=500, help="每次请求平均 token（默认 500）")
    ap.add_argument("--price", type=float, default=0.5, help="每 100 万 token 的单价（默认 0.5）")
    ap.add_argument("--minutes", type=float, default=10, help="持续多少分钟（默认 10）")
    ap.add_argument("--budget", type=float, default=0, help="token 预算（0 = 不设上限）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if a.rpm <= 0 or a.tokens <= 0 or a.minutes <= 0 or a.price < 0:
        msg = "rpm / tokens / minutes 需 > 0，price >= 0"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    requests = a.rpm * a.minutes
    total_tokens = requests * a.tokens
    cost = total_tokens / 1_000_000 * a.price
    per_min_tokens = a.rpm * a.tokens
    lines = ["[模拟] %.0f 次/分 × %.1f 分钟 = %.0f 次请求；每次 %.0f token" % (a.rpm, a.minutes, requests, a.tokens),
             "[总量] %.0f token；约 $%.4f（按 $%.2f / 1M token）" % (total_tokens, cost, a.price)]
    payload = {"ok": True, "requests": requests, "total_tokens": total_tokens, "cost_usd": round(cost, 6), "tokens_per_minute": per_min_tokens}
    if a.budget > 0:
        burn_min = a.budget / per_min_tokens if per_min_tokens else float("inf")
        exhausted = burn_min <= a.minutes
        lines.append("[预算] %.0f token → 每分钟烧 %.0f token，够用 %.1f 分钟（%s）" % (
            a.budget, per_min_tokens, burn_min, "本次会超标！" if exhausted else "本次够用"))
        payload.update({"budget": a.budget, "burn_minutes": round(burn_min, 2), "exhausted": exhausted})
    lines.append("[限流建议] 建议给每个用户/会话加 RPM 与每日 token 双上限；超过阈值告警并降级（短回答/排队）；长输入先截断。")
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())