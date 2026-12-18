#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_logcat_triage.py — logcat / 安卓运行日志体检：flag、URL、IP、包名、异常、凭证关键词（CTFkit · Mobile 原创 · 第 23 轮）

输入文本日志（logcat / crash / 抓到的应用输出），逐行分类统计：
  - flags：flag{…} 形态；urls：http(s)://…；ips：IPv4
  - packages：形如 com.example.ctf 的安卓包名（按出现次数 Top）
  - hits（关键词行）：exception（FATAL EXCEPTION / AndroidRuntime / Exception / Error）、credential（password/token/secret/Authorization/Bearer/api_key/cookie）、
    activity（ActivityManager / ActivityTaskManager / Start proc / Displayed）、network（OkHttp / Retrofit / url=/http）
每条命中给 行号 + 截断片段。

用法示例：
    python scripts/mobile/mob_logcat_triage.py --file logcat.txt --json
"""
import argparse
import json
import os
import re
import sys

FLAG_RE = re.compile(r"(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>]{4,200}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PKG_RE = re.compile(r"\b([a-z][a-z0-9_]+(?:\.[a-z][a-z0-9_]+){2,})\b")
HITS = [
    ("exception", re.compile(r"FATAL EXCEPTION|AndroidRuntime|Exception|Error", re.I)),
    ("credential", re.compile(r"password|passwd|pwd\s*[:=]|token|secret|Authorization|Bearer|api[_-]?key|cookie", re.I)),
    ("activity", re.compile(r"ActivityManager|ActivityTaskManager|Start proc|Displayed", re.I)),
    ("network", re.compile(r"OkHttp|Retrofit|url\s*=|https?://", re.I)),
]
PKG_BLACK = {"android.permission", "com.android.internal"}


def main():
    ap = argparse.ArgumentParser(description="logcat / 安卓日志体检：flag / URL / IP / 包名 / 异常 / 凭证关键词",
                                 epilog="示例: mob_logcat_triage.py --file logcat.txt --json")
    ap.add_argument("--file", required=True, help="日志文本文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    try:
        with open(a.file, "rb") as f:
            text = f.read().decode("utf-8", "replace")
    except Exception as e:
        return fail("读取失败: %s" % e)
    lines = text.splitlines()
    hits, flags, urls, ips, pkg_count = [], set(), set(), set(), {}
    counts = {}
    for i, line in enumerate(lines, 1):
        if not line.strip():
            continue
        for kind, rx in HITS:
            if rx.search(line):
                counts[kind] = counts.get(kind, 0) + 1
                if len(hits) < 200:
                    hits.append({"kind": kind, "line": i, "text": line.strip()[:200]})
        flags.update(FLAG_RE.findall(line))
        urls.update(URL_RE.findall(line))
        ips.update(IP_RE.findall(line))
        for m in PKG_RE.findall(line):
            if any(m == b or m.startswith(b + ".") for b in PKG_BLACK):
                continue
            pkg_count[m] = pkg_count.get(m, 0) + 1
    top_pkgs = sorted(pkg_count.items(), key=lambda x: (-x[1], x[0]))[:10]
    log = ["[logcat 体检] %d 行；命中: %s" % (len(lines), ", ".join("%s×%d" % (k, v) for k, v in sorted(counts.items())) or "无")]
    if top_pkgs:
        log.append("  包名: %s" % ", ".join("%s×%d" % (p, n) for p, n in top_pkgs[:6]))
    if flags:
        log.append("  [!] flag: %s" % ", ".join(sorted(flags)))
    if urls:
        log.append("  URL(%d): %s" % (len(urls), ", ".join(sorted(urls)[:6])))
    if ips:
        log.append("  IP(%d): %s" % (len(ips), ", ".join(sorted(ips)[:8])))
    for h in [h for h in hits if h["kind"] in ("exception", "credential")][:12]:
        log.append("  [%s] L%d  %s" % (h["kind"], h["line"], h["text"][:130]))
    out = {"ok": True, "lines": len(lines), "counts": counts, "packages": [{"name": p, "count": n} for p, n in top_pkgs],
           "flags": sorted(flags), "urls": sorted(urls), "ips": sorted(ips), "hits": hits}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())