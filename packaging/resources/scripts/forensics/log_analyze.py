#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""log_analyze.py — 日志分析：access.log / auth.log 状态码、Top IP、可疑行（CTFkit · 取证 forensics 原创 · 第 15 轮）

给一个 --file 或 --dir（扫 *.log / *.txt）：逐行识别
  - HTTP 访问日志（Common/Combined：IP - - [time] "METHOD path HTTP/x" status bytes）→ 状态码分布、Top IP、Top 路径、Top UA
  - 失败登录 / 暴力破解：Failed password / Invalid user / login failed / 401 / 403 计数与触发 IP
  - 可疑行：SQL 注入（union select / or 1=1 / sleep( / information_schema）、路径穿越（../）、XSS（<script）、命令（;id|whoami|/etc/passwd）、扫描器 UA（sqlmap/nikto/masscan）
--grep 可加自己的关键字；输出可疑行列表（文件:行号 + 原因 + 原文缩略）。

用法示例：
    python scripts/forensics/log_analyze.py --file access.log
    python scripts/forensics/log_analyze.py --dir logs/ --grep flag --json
"""
import argparse
import json
import os
import re
import sys
import urllib.parse

HTTP_RE = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) ([^"]*?) HTTP/[\d.]+" (\d{3}) (\d+|-)')
FAIL_RE = re.compile(r"(failed password|invalid user|login failed|authentication failure|failed login)", re.I)
IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
SUSPICIOUS = [
    ("sqli", re.compile(r"(union\s+select|or\s+1\s*=\s*1|sleep\s*\(|information_schema|'\s*--)", re.I)),
    ("traversal", re.compile(r"\.\./\.\./|/etc/passwd|/proc/self/environ", re.I)),
    ("xss", re.compile(r"<script|onerror\s*=|javascript:", re.I)),
    ("cmd", re.compile(r"(;\s*(id|whoami|uname|cat\b)|\|\s*(whoami|id\b)|wget\s+http|curl\s+http)", re.I)),
    ("scanner", re.compile(r"(sqlmap|nikto|masscan|nmap|dirbuster|gobuster|wfuzz|acunetix)", re.I)),
]


def classify_line(line: str):
    reasons = []
    m = HTTP_RE.match(line)
    if m and int(m.group(4)) in (401, 403):
        reasons.append("http-%s" % m.group(4))
    if FAIL_RE.search(line):
        reasons.append("auth-fail")
    # URL 编码过的攻击（%27 union%20select）先解码再匹配
    decoded = line + " " + urllib.parse.unquote_plus(line)
    for name, rx in SUSPICIOUS:
        if rx.search(decoded):
            reasons.append(name)
    return m, reasons


def main():
    ap = argparse.ArgumentParser(description="日志分析：HTTP 状态码/Top IP/Top 路径/失败登录/可疑攻击行",
                                 epilog="示例: log_analyze.py --file access.log --grep flag --json")
    ap.add_argument("--file", default="", help="单个日志文件")
    ap.add_argument("--dir", default="", help="目录（递归扫 .log/.txt 文件）")
    ap.add_argument("--grep", default="", help="额外关键字（不区分大小写），命中的行也列为可疑")
    ap.add_argument("--max", type=int, default=20, help="可疑行最多列几条（默认 20）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    files = []
    if a.file:
        if not os.path.isfile(a.file):
            return fail("文件不存在: %s" % a.file)
        files = [a.file]
    elif a.dir:
        if not os.path.isdir(a.dir):
            return fail("目录不存在: %s" % a.dir)
        for dp, dns, fns in os.walk(a.dir):
            dns.sort()
            for fn in sorted(fns):
                if fn.lower().endswith((".log", ".txt")):
                    files.append(os.path.join(dp, fn))
    else:
        return fail("至少要给 --file 或 --dir 之一")
    if not files:
        return fail("没有找到 .log/.txt 文件: %s" % a.dir, 1)
    kw = a.grep.lower()
    lines = http_lines = 0
    status, ips, paths, fail_ips, reasons_cnt, suspicious = {}, {}, {}, {}, {}, []
    for fp in files:
        try:
            f = open(fp, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with f:
            for no, raw in enumerate(f, 1):
                line = raw.rstrip("\r\n")
                if not line.strip():
                    continue
                lines += 1
                m, reasons = classify_line(line)
                if kw and kw in line.lower():
                    reasons.append("grep:" + a.grep)
                if m:
                    http_lines += 1
                    ip, path, st = m.group(1), m.group(3), m.group(4)
                    status[st] = status.get(st, 0) + 1
                    ips[ip] = ips.get(ip, 0) + 1
                    p = path.split("?")[0][:80]
                    paths[p] = paths.get(p, 0) + 1
                if reasons:
                    for r in set(reasons):
                        reasons_cnt[r] = reasons_cnt.get(r, 0) + 1
                    if "auth-fail" in reasons or "http-401" in reasons or "http-403" in reasons:
                        ipm = HTTP_RE.match(line)
                        if ipm:
                            ip = ipm.group(1)
                        else:
                            ipm2 = IPV4_RE.search(line)
                            ip = ipm2.group(0) if ipm2 else (line.split(" ")[0][:40] or "?")
                        fail_ips[ip] = fail_ips.get(ip, 0) + 1
                    if len(suspicious) < 100:
                        suspicious.append({"file": os.path.basename(fp), "line": no, "reasons": sorted(set(reasons)), "preview": line[:200]})
    top = lambda d, n=5: [{"k": k, "count": v} for k, v in sorted(d.items(), key=lambda kv: -kv[1])[:n]]
    log = ["[日志分析] 文件 %d 个 | 行 %d | HTTP 行 %d | 可疑行 %d" % (len(files), lines, http_lines, len(suspicious)),
           "  状态码: " + ", ".join("%s=%d" % kv for kv in sorted(status.items(), key=lambda kv: -kv[1])[:8]),
           "  Top IP: " + ", ".join("%s(%d)" % (x["k"], x["count"]) for x in top(ips)),
           "  可疑原因: " + ", ".join("%s=%d" % kv for kv in sorted(reasons_cnt.items(), key=lambda kv: -kv[1]))]
    if fail_ips:
        log.append("  失败登录/401/403 来源: " + ", ".join("%s(%d)" % (k, v) for k, v in sorted(fail_ips.items(), key=lambda kv: -kv[1])[:6]))
    for s in suspicious[:a.max]:
        log.append("  %s:%d [%s] %s" % (s["file"], s["line"], ",".join(s["reasons"]), s["preview"][:140]))
    payload = {"ok": True, "files": len(files), "lines": lines, "http_lines": http_lines, "status_counts": status,
               "top_ips": top(ips), "top_paths": top(paths), "fail_ips": top(fail_ips), "reason_counts": reasons_cnt,
               "suspicious_count": len(suspicious), "suspicious": suspicious[:a.max]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())