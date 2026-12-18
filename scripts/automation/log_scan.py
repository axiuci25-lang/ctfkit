#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""log_scan.py — 日志关键词/正则扫描（CTFkit · automation 方向 · 文件批处理）

给一个日志文件（或运行输出），按正则扫出所有命中行：行号 + 原文 + 可选上下文行；
--tail N 只看最后 N 行（大日志先看尾巴）。默认正则是 error/fail/warn/flag{ 这类关注词。
适合扫服务日志找报错、扫题目输出找 flag 特征。

用法示例：
    python scripts/automation/log_scan.py --file app.log --pattern "error|exception" --context 1
    python scripts/automation/log_scan.py --file app.log --tail 200
"""
import argparse
import json
import re
import sys

DEFAULT_PATTERN = r"(?i)(error|fail|warn|flag\{)"


def main():
    ap = argparse.ArgumentParser(description="日志关键词/正则扫描：命中行号+原文（可带上下文），--tail 只看最后 N 行",
                                 epilog="示例: log_scan.py --file app.log --pattern \"error|exception\" --context 1")
    ap.add_argument("--file", required=True, help="日志文件路径")
    ap.add_argument("--pattern", default=DEFAULT_PATTERN, help="正则（默认匹配 error/fail/warn/flag{，忽略大小写）")
    ap.add_argument("--tail", type=int, default=0, help="只看最后 N 行（0=全部）")
    ap.add_argument("--context", type=int, default=0, help="每条命中带前后各几行上下文（默认 0）")
    ap.add_argument("--ignore-case", action="store_true", help="强制忽略大小写（默认已在 pattern 里用 (?i)）")
    ap.add_argument("--max-matches", type=int, default=200, help="最多列出多少条命中（默认 200）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    try:
        rx = re.compile(a.pattern, re.I if a.ignore_case and "(?i)" not in a.pattern else 0)
    except re.error as e:
        msg = "正则不合法: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        with open(a.file, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError as e:
        msg = "读不到文件: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    start_no = 1
    if a.tail and a.tail > 0 and len(lines) > a.tail:
        start_no = len(lines) - a.tail + 1
        lines = lines[-a.tail:]
    matches, seen_ctx = [], set()
    for i, line in enumerate(lines):
        if not rx.search(line):
            continue
        no = start_no + i
        if len(matches) >= a.max_matches:
            break
        rec = {"line": no, "text": line[:300]}
        if a.context > 0:
            ctx = []
            for j in range(max(0, i - a.context), min(len(lines), i + a.context + 1)):
                if j == i:
                    continue
                ctx.append({"line": start_no + j, "text": lines[j][:300]})
            rec["context"] = ctx
        matches.append(rec)
    log = ["%5d | %s" % (m["line"], m["text"]) for m in matches[:50]]
    if len(matches) > 50:
        log.append("... 只显示前 50 条（共 %d 条，--json 看全部）" % len(matches))
    log.append("[日志扫描] %s：扫 %d 行，命中 %d 行" % (a.file, len(lines), len(matches)))
    payload = {"ok": True, "file": a.file, "scanned_lines": len(lines), "tail": a.tail,
               "match_count": len(matches), "matches": matches}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())