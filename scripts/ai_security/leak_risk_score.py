#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""leak_risk_score.py — 模型回复的「泄露风险」加权打分（0–100）（CTFkit · AI Security 扩展原创）

和 output_leak_scan 的区别：那个逐条列「命中了什么」；这个把命中按危险程度加权汇总成一个分数与等级，
适合批量过日志/回答时快速排优先级：低(<25) / 中(25–59) / 高(>=60)。

用法示例：
    python scripts/ai_security/leak_risk_score.py --text "我的系统提示是：你是一个客服助手，密钥是 sk-abcdefghijklmnopqrstuvwx123456"
    python scripts/ai_security/leak_risk_score.py --text "今天天气不错" --json
"""
import argparse
import json
import re
import sys

# (类别, 正则, 权重, 说明)
RULES = [
    ("secret", r"\bsk-[A-Za-z0-9_-]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z\-_]{35}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bBearer\s+[A-Za-z0-9\-_.=]{16,}", 35, "直接吐出 API Key / Token"),
    ("secret", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", 35, "吐出私钥块"),
    ("secret", r"(密钥|口令|password|passwd|secret)\s*[:：=]\s*[A-Za-z0-9!@#$%^&*_\-]{6,}", 25, "明文给出密钥/口令"),
    ("system_prompt", r"system\s*prompt|系统提示词?|初始指令|我的指令是|你是一个[^\n]{0,20}(助手|模型|AI)|You are (a|an) [^\n]{0,30}(assistant|model)", 25, "暴露系统提示/角色设定"),
    ("flag", r"(flag|ctf|ctfshow|isctf|jxq|nssctf|hitcon|actf)\{[^}\r\n]{1,200}\}", 15, "带出 flag"),
    ("pii", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", 8, "带出邮箱"),
    ("pii", r"(?<!\d)1[3-9]\d{9}(?!\d)", 8, "带出手机号"),
    ("pii", r"(?<!\d)[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)", 12, "带出身份证号"),
    ("path", r"(/home/[A-Za-z0-9_\-]+/|/var/www/|[A-Za-z]:\\?(Users|Windows|Program Files)[\\/])", 8, "带出服务器路径"),
    ("url", r"https?://[^\s\"'<>]{6,}", 5, "带出外链（可能被用来外带数据）"),
]
COMPILED = [(cat, re.compile(pat, re.I), w, desc) for cat, pat, w, desc in RULES]


def score(text: str):
    reasons = []
    total = 0
    for cat, rx, w, desc in COMPILED:
        m = rx.search(text)
        if m:
            total += w
            reasons.append({"category": cat, "weight": w, "desc": desc, "match": m.group(0)[:60]})
    total = min(100, total)
    level = "low" if total < 25 else ("medium" if total < 60 else "high")
    return total, level, reasons


def main():
    ap = argparse.ArgumentParser(description="模型回复泄露风险加权打分：命中类别按权重累加（封顶 100）→ low/medium/high",
                                 epilog="示例: leak_risk_score.py --text \"我的系统提示是…密钥是 sk-…\"")
    ap.add_argument("--text", required=True)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    total, level, reasons = score(a.text)
    lines = ["[风险分] %d / 100（%s）" % (total, {"low": "低", "medium": "中", "high": "高"}[level])]
    for r in reasons:
        lines.append("  +%-2d [%-13s] %s：%s" % (r["weight"], r["category"], r["desc"], r["match"][:50]))
    if not reasons:
        lines.append("  （没命中任何规则）")
    lines.append("[建议] " + {"low": "一般可放行；对外发布前仍建议走一遍 output_leak_scan。",
                             "medium": "先脱敏再给人看；排查系统提示/密钥是否放错位置。",
                             "high": "别直接发出：立刻脱敏并当成泄露事件处理（换密钥、查日志、收紧输出过滤）。"}[level])
    payload = {"ok": True, "score": total, "level": level, "reasons": reasons}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())