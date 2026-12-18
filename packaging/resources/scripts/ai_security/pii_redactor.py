#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pii_redactor.py — 文本 PII 脱敏：邮箱 / 手机号 / 身份证 / IP / API Key / 银行卡（Luhn 校验）→ 占位符（CTFkit · AI Security 原创 · 第 20 轮）

把准备喂给大模型或写进报告的文本先过一遍脱敏：按 --mask 选择要脱敏的类别（默认全部），命中替换成 [EMAIL]/[PHONE]/[IDCARD]/[IP]/[KEY]/[CARD]
并返回每类命中次数。银行卡号用 Luhn 校验过滤假阳性；身份证按 18 位（末位可为 X）识别。

用法示例：
    python scripts/ai_security/pii_redactor.py --text "联系 a.b@example.com 或 13812345678，卡号 4111 1111 1111 1111"
    python scripts/ai_security/pii_redactor.py --file log.txt --mask email,key --json
"""
import argparse
import json
import os
import re
import sys

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
IDCARD_RE = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")
IP_RE = re.compile(r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)")
KEY_RE = re.compile(r"(?<![A-Za-z0-9])(?:sk|pk|api)[-_][A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){15,18}\d(?!\d)")
ALL_KINDS = ["email", "phone", "idcard", "ip", "key", "card"]
PLACEHOLDER = {"email": "[EMAIL]", "phone": "[PHONE]", "idcard": "[IDCARD]", "ip": "[IP]", "key": "[KEY]", "card": "[CARD]"}


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def redact(text: str, kinds):
    counts = {k: 0 for k in ALL_KINDS}
    out = text
    for k in kinds:
        rx = {"email": EMAIL_RE, "phone": PHONE_RE, "idcard": IDCARD_RE, "ip": IP_RE, "key": KEY_RE, "card": CARD_RE}[k]

        def repl(m, _k=k):
            s = m.group(0)
            if _k == "card":
                digits = re.sub(r"\D", "", s)
                if not (16 <= len(digits) <= 19 and luhn_ok(digits)):
                    return s
            counts[_k] += 1
            return PLACEHOLDER[_k]

        out = rx.sub(repl, out)
    # 同一次替换里如果 [CARD] 等占位符被其他规则误伤（不太可能），保持顺序 email→phone→idcard→ip→key→card 足够
    return out, counts


def main():
    ap = argparse.ArgumentParser(description="文本 PII 脱敏：邮箱 / 手机号 / 身份证 / IP / API Key / 银行卡（Luhn 校验）→ 占位符",
                                 epilog="示例: pii_redactor.py --text \"a@b.com 13812345678\" --json")
    ap.add_argument("--text", default="", help="输入文本")
    ap.add_argument("--file", default="", help="从文件读取（utf-8）")
    ap.add_argument("--mask", default="all", help="要脱敏的类别（逗号分隔）：email,phone,idcard,ip,key,card 或 all")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    text = a.text
    if a.file:
        if not os.path.isfile(a.file):
            return fail("文件不存在: %s" % a.file, 2)
        with open(a.file, "rb") as f:
            text = f.read().decode("utf-8", "replace")
    if not text:
        return fail("需要 --text 或 --file（不能为空）")
    if a.mask.strip().lower() == "all":
        kinds = ALL_KINDS
    else:
        kinds = [k.strip().lower() for k in a.mask.split(",") if k.strip()]
        bad = [k for k in kinds if k not in ALL_KINDS]
        if bad:
            return fail("未知类别 %s；可选: %s" % (", ".join(bad), ", ".join(ALL_KINDS)))
        kinds = [k for k in ALL_KINDS if k in kinds]
    red, counts = redact(text, kinds)
    total = sum(counts.values())
    log = ["[PII 脱敏] 命中 %d 处：%s" % (total, ", ".join("%s=%d" % (k, v) for k, v in counts.items() if v) or "无")]
    log.append("  结果: " + red[:400].replace("\n", " "))
    payload = {"ok": True, "total": total, "counts": counts, "redacted": red}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())