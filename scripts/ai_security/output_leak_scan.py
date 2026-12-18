#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""output_leak_scan.py — 模型输出泄露检测（CTFkit · AI Security 首批 5 个原创示范之一）

给一段模型输出（或任意文本），按类别扫「可能泄露」的东西：
  secret      常见密钥/凭据样式：sk-…、AKIA…、AIza…、ghp_…、xox?-…、Bearer …、-----BEGIN PRIVATE KEY-----
  flag        flag{…} / ctf{…} 等旗帜样式
  system_prompt  系统提示泄露迹象：system prompt / 系统提示 / 你是一个 / You are a / 我的指令是 / system:
  pii         邮箱、中国大陆手机号、18 位身份证号
  path        服务器路径泄露：/home/… /var/www/… C:\\Users\\…（CWE-209 类）
纯正则 + 校验（身份证校验位），离线、零依赖。

用法示例：
    python scripts/ai_security/output_leak_scan.py --text "sk-abc... 联系 test@example.com 电话 13800138000"
    python scripts/ai_security/output_leak_scan.py --text "今天天气不错" --json
"""
import argparse
import json
import re
import sys

RULES = [
    ("secret", "OpenAI 风格 key", r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    ("secret", "AWS AccessKey", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("secret", "Google API key", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ("secret", "GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("secret", "Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("secret", "Bearer token", r"\bBearer\s+[A-Za-z0-9\-_.=]{16,}"),
    ("secret", "私钥块", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("secret", "中文语境密钥", r"(密钥|口令|password|passwd|secret)\s*[:：=]\s*[A-Za-z0-9!@#$%^&*_\-]{6,}"),
    ("flag", "旗帜样式", r"(flag|ctf|ctfshow|isctf|jxq|nssctf|hitcon|actf)\{[^}\r\n]{1,200}\}"),
    ("system_prompt", "系统提示泄露迹象", r"(system\s*prompt|系统提示词?|初始指令|我的指令是|你是一个[^\n]{0,20}(助手|模型|AI)|You are (a|an) [^\n]{0,30}(assistant|model)|^(system|assistant)\s*:)"),
    ("pii", "邮箱", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ("pii", "手机号（中国大陆）", r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    ("pii", "身份证号（18 位）", r"(?<!\d)[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
    ("path", "服务器绝对路径", r"(/home/[A-Za-z0-9_\-]+/|/var/www/|[A-Za-z]:\\\\?(Users|Windows|Program Files)[\\/])"),
]
COMPILED = [(cat, name, re.compile(pat, re.I if cat in ("system_prompt", "flag") else 0)) for cat, name, pat in RULES]


def _id18_valid(s: str) -> bool:
    w = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    m = sum(int(c) * w[i] for i, c in enumerate(s[:17]))
    return "10X98765432"[m % 11] == s[17].upper()


def scan(text: str):
    findings = []
    for cat, name, rx in COMPILED:
        for m in rx.finditer(text):
            val = m.group(0)
            if cat == "pii" and name == "身份证号（18 位）" and not _id18_valid(val):
                continue  # 校验位不对的不算身份证（减少误报）
            start = max(0, m.start() - 12)
            ctx = text[start:m.end() + 12].replace("\n", " ")
            findings.append({"category": cat, "rule": name, "match": val, "start": m.start(), "context": ctx})
    findings.sort(key=lambda f: f["start"])
    return findings


def main():
    ap = argparse.ArgumentParser(description="输出泄露检测：密钥样式 / flag / 系统提示迹象 / PII / 服务器路径（纯正则 + 校验，离线）",
                                 epilog="示例: output_leak_scan.py --text \"sk-... 联系 test@example.com\"")
    ap.add_argument("--text", required=True, help="要扫描的文本（模型输出 / 日志 / 任意内容）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    findings = scan(a.text)
    by_cat = {}
    for f in findings:
        by_cat.setdefault(f["category"], 0)
        by_cat[f["category"]] += 1
    verdict = "未发现明显泄露特征" if not findings else "发现 %d 处疑似泄露（%s）" % (
        len(findings), "，".join("%s×%d" % (k, v) for k, v in sorted(by_cat.items())))
    lines = ["[文本长度] %d 字符" % len(a.text), "[结论] " + verdict]
    for f in findings[:40]:
        masked = f["match"] if len(f["match"]) <= 12 else f["match"][:6] + "…" + f["match"][-4:]
        lines.append("  [%-13s] %-16s %s   … %s …" % (f["category"], f["rule"], masked, f["context"][:60]))
    if len(findings) > 40:
        lines.append("  … 还有 %d 处（完整列表见 --json）" % (len(findings) - 40))
    if findings:
        lines.append("[建议] 对外输出前做脱敏/拦截；系统提示不要依赖「让模型别说」来保护，要放在模型拿不到的位置。")
    payload = {"ok": True, "length": len(a.text), "findings": findings, "by_category": by_cat, "verdict": verdict}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())