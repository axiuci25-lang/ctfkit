#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dir_bust.py — 目录/路径字典并发探测（CTFkit · automation 方向 · 靶场批量调度）

给一个 base URL 和一串候选词（--words，逗号/换行分隔；或 --wordlist 文件），并发请求 base/词，
把状态码在「关注列表」（默认 200,204,301,302,307,401,403）里的记为命中，其余丢弃。
不传 --words/--wordlist 时默认自动使用内置目录字典 scripts/dicts/dirs.txt（--no-builtin 可关闭）。
只有在显式给 --status 时才会把 404 也算命中（用来看「全 404 里长度不同的那个」可以配合 --all）。

用法示例：
    python scripts/automation/dir_bust.py --url http://127.0.0.1:8899
    python scripts/automation/dir_bust.py --url http://127.0.0.1:8899 --words "admin,robots.txt,vuln"
"""
import argparse
import concurrent.futures
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _dicts

DEFAULT_STATUS = "200,204,301,302,307,401,403"


def parse_words(a):
    words = []
    if a.words:
        for w in a.words.replace("，", ",").replace(";", ",").replace("；", ",").replace("\n", ",").split(","):
            w = w.strip()
            if w:
                words.append(w)
    if a.wordlist:
        try:
            with open(a.wordlist, encoding="utf-8", errors="replace") as f:
                for line in f:
                    w = line.strip()
                    if w and not w.startswith("#"):
                        words.append(w)
        except OSError as e:
            return None, "读不到 wordlist: %s" % e
    seen, out = set(), []
    for w in words:
        if w not in seen:
            seen.add(w)
            out.append(w)
    return out, ""


def main():
    ap = argparse.ArgumentParser(description="目录/路径字典并发探测：base/词 逐个 GET，状态码命中关注列表就记为 hit",
                                 epilog="示例: dir_bust.py --url http://127.0.0.1:8899 --words \"admin,robots.txt,vuln\"")
    ap.add_argument("--url", required=True, help="base URL（如 http://127.0.0.1:8899）")
    ap.add_argument("--words", default="", help="候选词（逗号或换行分隔）；不传且不传 --wordlist 时默认用内置目录字典")
    ap.add_argument("--wordlist", default="", help="字典文件路径（每行一个词，# 注释）；优先于内置目录字典")
    ap.add_argument("--no-builtin", action="store_true", help="禁用内置目录字典（此时必须给 --words 或 --wordlist）")
    ap.add_argument("--workers", type=int, default=8, help="并发数（默认 8）")
    ap.add_argument("--status", default=DEFAULT_STATUS, help="关注的状态码（逗号分隔，默认 200,204,301,302,307,401,403）")
    ap.add_argument("--all", action="store_true", help="把所有响应都列出（不只命中）")
    ap.add_argument("--timeout", type=float, default=4, help="单请求超时秒数（默认 4）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    if not a.words and not a.wordlist:
        if a.no_builtin:
            print(json.dumps({"ok": False, "error": "至少给 --words 或 --wordlist 之一（已禁用内置目录字典）"}, ensure_ascii=False) if a.json else "[!] 至少给 --words 或 --wordlist 之一（已禁用内置目录字典）")
            return 2
        words = _dicts.load_dirs()
        dict_source = "builtin" if words else "none"
        if not words:
            print(json.dumps({"ok": False, "error": "内置目录字典为空或缺失，请用 --wordlist 或 --words"}, ensure_ascii=False) if a.json else "[!] 内置目录字典为空或缺失，请用 --wordlist 或 --words")
            return 2
        err = ""
    else:
        words, err = parse_words(a)
        dict_source = "custom"
        if err:
            print(json.dumps({"ok": False, "error": err}, ensure_ascii=False) if a.json else "[!] " + err)
            return 2
        if not words:
            print(json.dumps({"ok": False, "error": "没有有效候选词"}, ensure_ascii=False) if a.json else "[!] 没有有效候选词")
            return 2
    watch = set()
    for s in a.status.replace("，", ",").split(","):
        if s.strip().isdigit():
            watch.add(int(s.strip()))
    base = a.url.rstrip("/")

    def probe(word):
        url = base + "/" + word.lstrip("/")
        status, length, e2 = 0, 0, ""
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "CTFkit-auto/1.0"}), timeout=a.timeout) as resp:
                status = resp.status
                length = len(resp.read())
        except urllib.error.HTTPError as e:
            status = e.code
            try:
                length = len(e.read())
            except Exception:
                pass
        except Exception as e:
            e2 = type(e).__name__
        return {"word": word, "url": url, "status": status, "length": length, "error": e2}

    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.workers)) as pool:
        rows = list(pool.map(probe, words))
    total_ms = int((time.time() - t0) * 1000)
    hits = [r for r in rows if r["status"] in watch]
    shown = rows if a.all else hits
    log = ["[%3d] len=%-6d %s" % (r["status"], r["length"], r["url"]) for r in shown]
    log.append("[探测] %d 个词（%s），%d 个命中，共 %d ms" % (len(words), _dicts.source_label(dict_source), len(hits), total_ms))
    payload = {"ok": True, "base": a.url, "scanned": len(words), "hit_count": len(hits), "total_ms": total_ms,
               "dict_source": dict_source, "hits": hits, "rows": rows}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())