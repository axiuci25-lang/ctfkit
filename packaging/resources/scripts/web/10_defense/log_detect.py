#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
"""
日志检测 —— 从访问日志里翻出谁在试注入
------------------------------------------------------------------
守方视角：注入不一定成功，但一定会在日志里留痕。
本脚本按"像注入"的模式扫日志，按 IP 汇总，给出最可疑的前几名。
"""
import argparse, collections, re, urllib.parse

SIGS = [
    (r"union\s+(all\s+)?select", "UNION 联合查询", 10),
    (r"and\s+\d+\s*=\s*\d+", "布尔条件", 6),
    (r"or\s+\d+\s*=\s*\d+", "布尔条件", 6),
    (r"sleep\s*\(|benchmark\s*\(|pg_sleep", "时间盲注", 10),
    (r"information_schema", "探库结构", 9),
    (r"load_file\s*\(|into\s+outfile", "读写文件", 10),
    (r"extractvalue\s*\(|updatexml\s*\(", "报错注入", 9),
    (r"\-\-\s*\-?\s*$", "注释截断", 5),
    (r"\.\./\.\./|%2e%2e%2f", "路径穿越（顺带）", 7),
    (r"<\s*script|onerror\s*=", "XSS 尝试（顺带）", 6),
    (r"\$where|\$ne|%24ne", "NoSQL 操作符", 8),
    (r"waitfor\s+delay", "时间盲注(MSSQL)", 10),
]

LINE_RE = re.compile(
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3}).*?"(?P<method>[A-Z]+)\s+(?P<path>\S+).*?"\s+(?P<status>\d{3})')

def main():
    ap = argparse.ArgumentParser(
        description="日志检测：扫访问日志，找出像 SQL 注入的请求并按 IP 排名。",
        epilog="例：python 10_defense/log_detect.py --file access.log --top 10")
    ap.add_argument("--file", required=True, help="日志文件（Nginx/Apache 通用格式都能认）")
    ap.add_argument("--top", type=int, default=10, help="列出前几名 IP，默认 10")
    ap.add_argument("--min-score", type=int, default=5, help="低于这个分不算可疑，默认 5")
    ap.add_argument("--show", type=int, default=20, help="最多展示多少条原始请求，默认 20")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    hits = []
    by_ip = collections.Counter()
    rules_hit = collections.Counter()
    total = 0

    with open(a.file, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            total += 1
            m = LINE_RE.search(line)
            ip = m.group("ip") if m else "-"
            target = urllib.parse.unquote((m.group("path") if m else line) or "").lower()
            score, reasons = 0, []
            for pat, name, w in SIGS:
                if re.search(pat, target, re.I):
                    score += w
                    reasons.append(name)
                    rules_hit[name] += 1
            if score >= a.min_score:
                hits.append({"ip": ip, "score": score, "reasons": reasons,
                             "url": target[:200], "line": line.strip()[:300]})
                by_ip[ip] += 1

    if a.json:
        json_out({"file": a.file, "lines": total, "hits": len(hits),
                  "by_ip": by_ip.most_common(a.top), "rules": rules_hit.most_common(),
                  "samples": hits[:a.show]})
        return

    print()
    info("共读 %d 行，可疑 %d 条" % (total, len(hits)))
    if not hits:
        ok("没扫到像注入的请求。也可能日志里 URL 被截断了（log_format 要记完整 $request_uri）")
        return

    def mask(ip):
        p = ip.split(".")
        return ".".join(p[:3] + ["x"]) if len(p) == 4 else ip

    rows = [[mask(ip), n] for ip, n in by_ip.most_common(a.top)]
    table(rows, ["IP（末位打码）", "可疑请求数"])
    print()
    table([[n, c] for n, c in rules_hit.most_common()], ["命中的手法", "次数"])
    print()
    for h in hits[:a.show]:
        print("  %-15s %s" % (h["ip"], h["url"]))
    if len(hits) > a.show:
        print("  …… 还有 %d 条（用 --show 调大）" % (len(hits) - a.show))
    print()
    bad("建议：① 先把这些 IP 拉黑 ② 再查同 IP 有没有成功过（200 且长度异常）")

if __name__ == "__main__":
    main()
