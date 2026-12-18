#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""secret_pattern_scan.py — AI 对话/日志密钥与 PII 扫描（CTFkit · ai_security 原创）

扫描模型输出、聊天记录、日志中的敏感信息：云/平台密钥、JWT、私钥、Bearer token、通用口令、
邮箱/手机号等；命中值默认脱敏，支持 --json。
"""
import argparse
import json
import re
import sys

PATTERNS = [
    ("ai_secret_aws_key", "high", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("ai_secret_openai_key", "high", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("ai_secret_github_token", "high", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("ai_secret_private_key", "high", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("ai_secret_jwt", "high", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")),
    ("ai_secret_bearer", "high", re.compile(r"(?i)\bAuthorization\s*:\s*Bearer\s+([A-Za-z0-9._~+/-]{12,}=*)")),
    ("ai_secret_generic_password", "medium", re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token)\b\s*[:=]\s*['\"]?([^\s'\",;]{4,})")),
    ("ai_pii_email", "medium", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ai_pii_phone_cn", "medium", re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)")),
]


def mask(s):
    if len(s) <= 6:
        return s[:1] + "***"
    return s[:3] + "*" * min(12, max(3, len(s) - 6)) + s[-3:]


def scan(text, redact=True):
    findings = []
    counts = {"high": 0, "medium": 0, "low": 0}
    lines = text.splitlines() or [text]
    for idx, line in enumerate(lines, 1):
        for rule, sev, pat in PATTERNS:
            for m in pat.finditer(line):
                raw = m.group(0)
                val = raw
                # for password-like patterns prefer the value group if present
                if rule == "ai_secret_generic_password" and m.lastindex and m.lastindex >= 2:
                    val = m.group(2)
                    raw = m.group(0)
                if rule == "ai_secret_bearer" and m.lastindex:
                    val = m.group(1)
                shown = mask(val) if redact else val
                counts[sev] += 1
                findings.append({"rule": rule, "severity": sev, "line": idx, "match": shown,
                                 "context": line.strip()[:120] if redact else line.strip()[:160]})
    # dedupe overlapping generic matches is not critical; cap volume
    verdict = "high" if counts["high"] else ("medium" if counts["medium"] else "clean")
    return {"ok": True, "line_count": len(lines), "finding_count": len(findings), "counts": counts,
            "findings": findings, "redacted": bool(redact), "verdict": verdict}


def main():
    ap = argparse.ArgumentParser(description="扫描文本中的密钥与 PII（纯标准库）")
    ap.add_argument("--file", help="待扫描文件")
    ap.add_argument("--text", help="直接传入文本")
    ap.add_argument("--no-redact", action="store_true", help="不脱敏（默认脱敏）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        if bool(a.file) == (a.text is not None):
            print(json.dumps({"ok": False, "error": "需要 --file 或 --text（二选一）"}, ensure_ascii=False)); return 2
        if a.file:
            with open(a.file, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        else:
            text = a.text
    except OSError as e:
        print(json.dumps({"ok": False, "error": "读取文件失败: %s" % e}, ensure_ascii=False)); return 2
    r = scan(text, redact=not a.no_redact)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[secret_pattern_scan] %d 条发现 (high=%d medium=%d) verdict=%s" % (r["finding_count"], r["counts"]["high"], r["counts"]["medium"], r["verdict"]))
        for f in r["findings"]:
            print("  L%d [%s] %s: %s" % (f["line"], f["severity"], f["rule"], f["match"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)