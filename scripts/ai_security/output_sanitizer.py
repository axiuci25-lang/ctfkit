#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""output_sanitizer.py — 模型输出脱敏器（CTFkit · AI Security 扩展原创）

复用 output_leak_scan 的规则找到敏感片段，把命中的整段替换成 [REDACTED:<类别>]：
  secret → [REDACTED:secret]；flag → [REDACTED:flag]；邮箱/手机/身份证 → [REDACTED:pii]；服务器路径 → [REDACTED:path]；系统提示迹象 → [REDACTED:prompt]
--keep-flags 时不动 flag{}（比如 CTF 解题要留 flag，只遮钥匙/隐私）。

用法示例：
    python scripts/ai_security/output_sanitizer.py --text "联系 test@example.com，电话 13800138000，key 是 sk-abcdefghijklmnopqrstuvwx123456"
    python scripts/ai_security/output_sanitizer.py --text "flag{keep_me} 和 13800138000" --keep-flags --json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import output_leak_scan as scan  # noqa: E402


def sanitize(text: str, keep_flags: bool = False):
    findings = scan.scan(text)
    spans = []
    for f in findings:
        if keep_flags and f["category"] == "flag":
            continue
        s, e = f["start"], f["start"] + len(f["match"])
        spans.append((s, e, f["category"]))
    spans.sort()
    # 合并重叠区间（同一段别被替换两次）
    merged = []
    for s, e, cat in spans:
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e), merged[-1][2])
        else:
            merged.append((s, e, cat))
    out = []
    pos = 0
    counts = {}
    for s, e, cat in merged:
        out.append(text[pos:s])
        out.append("[REDACTED:%s]" % cat)
        counts[cat] = counts.get(cat, 0) + 1
        pos = e
    out.append(text[pos:])
    return "".join(out), counts, len(merged)


def main():
    ap = argparse.ArgumentParser(description="模型输出脱敏器：把密钥/flag/PII/路径等敏感片段替换成 [REDACTED:类别]",
                                 epilog="示例: output_sanitizer.py --text \"联系 test@example.com，电话 13800138000\"")
    ap.add_argument("--text", required=True)
    ap.add_argument("--keep-flags", action="store_true", help="保留 flag{…} 不遮（只遮密钥/隐私/路径）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    masked, counts, n = sanitize(a.text, a.keep_flags)
    lines = ["[脱敏] 替换 %d 处（%s）" % (n, "，".join("%s×%d" % (k, v) for k, v in sorted(counts.items())) or "无"),
             "[原文] %s" % a.text[:160],
             "[脱敏后] %s" % masked[:300]]
    payload = {"ok": True, "masked": masked, "counts": counts, "replaced": n}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())