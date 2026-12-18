#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""http_batch.py — 并发 HTTP 批量请求 + 限速（CTFkit · automation 方向 · 靶场批量调度）

一条命令把一串 URL 并发发出去，可选每秒速率上限（--rate），汇总每个 URL 的状态码/长度/耗时，
并按状态码分组、列出不同长度（找「长度不一样的那个」是靶场刷题常用套路）。
只用标准库 urllib + 线程池；适合批量探洞、对比响应长度找注入/越权线索。

用法示例：
    python scripts/automation/http_batch.py --urls "http://127.0.0.1:8899/ ; http://127.0.0.1:8899/vuln/get?id=1" --workers 4 --rate 5
"""
import argparse
import concurrent.futures
import json
import threading
import time
import urllib.error
import urllib.request

DEFAULT_UA = "CTFkit-auto/1.0"


class RateLimiter:
    def __init__(self, rate):
        self.interval = (1.0 / rate) if rate and rate > 0 else 0.0
        self.next_slot = 0.0
        self.lock = threading.Lock()

    def wait(self):
        if self.interval <= 0:
            return
        with self.lock:
            now = time.time()
            slot = max(now, self.next_slot)
            self.next_slot = slot + self.interval
        delay = slot - time.time()
        if delay > 0:
            time.sleep(delay)


def parse_headers(text):
    out = {}
    for part in (text or "").replace("；", ";").split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def parse_urls(text):
    urls = []
    for line in (text or "").replace("；", "\n").replace(";", "\n").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        urls.append(line)
    return urls


def main():
    ap = argparse.ArgumentParser(description="并发 HTTP 批量请求 + 限速：逐 URL 状态码/长度/耗时，按状态码分组并列出不同长度",
                                 epilog="示例: http_batch.py --urls \"http://127.0.0.1:8899/\" --workers 4 --rate 5")
    ap.add_argument("--urls", required=True, help="URL 列表（每行一个，或 ; 分隔，# 开头为注释；可写 `POST url`）")
    ap.add_argument("--method", default="", help="覆盖方法（默认按每行前缀，缺省 GET）")
    ap.add_argument("--body", default="", help="POST/PUT 请求体（可选）")
    ap.add_argument("--headers", default="", help="额外请求头，形如 `A: 1; B: 2`（可选）")
    ap.add_argument("--workers", type=int, default=4, help="并发数（默认 4）")
    ap.add_argument("--rate", type=float, default=0, help="每秒最多请求数（0=不限速）")
    ap.add_argument("--timeout", type=float, default=5, help="单个请求超时秒数（默认 5）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    items = []
    for line in parse_urls(a.urls):
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].upper() in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"):
            items.append((a.method.upper() or parts[0].upper(), parts[1].strip()))
        else:
            items.append((a.method.upper() or "GET", line))
    if not items:
        print(json.dumps({"ok": False, "error": "没有有效 URL"}, ensure_ascii=False) if a.json else "[!] 没有有效 URL")
        return 2
    limiter = RateLimiter(a.rate)
    headers = {"User-Agent": DEFAULT_UA}
    headers.update(parse_headers(a.headers))
    body = a.body.encode("utf-8") if a.body else None

    def one(idx_item):
        idx, (method, url) = idx_item
        limiter.wait()
        t0 = time.time()
        row = {"i": idx, "method": method, "url": url, "status": 0, "length": 0, "ms": 0, "error": ""}
        try:
            req = urllib.request.Request(url, data=body if method in ("POST", "PUT", "PATCH") else None,
                                         headers=headers, method=method)
            with urllib.request.urlopen(req, timeout=a.timeout) as resp:
                data = resp.read()
                row["status"] = resp.status
                row["length"] = len(data)
        except urllib.error.HTTPError as e:
            row["status"] = e.code
            try:
                row["length"] = len(e.read())
            except Exception:
                row["length"] = 0
        except Exception as e:
            row["error"] = "%s: %s" % (type(e).__name__, e)
        row["ms"] = int((time.time() - t0) * 1000)
        return row

    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.workers)) as pool:
        rows = list(pool.map(one, list(enumerate(items, 1))))
    rows.sort(key=lambda r: r["i"])
    total_ms = int((time.time() - t0) * 1000)

    status_counts = {}
    lengths = {}
    for r in rows:
        k = str(r["status"]) if not r["error"] else "ERR"
        status_counts[k] = status_counts.get(k, 0) + 1
        lengths[r["length"]] = lengths.get(r["length"], 0) + 1
    errors = sum(1 for r in rows if r["error"])
    ok = errors == 0
    log = ["[%2d] %-4s %-4s len=%-6d %5d ms  %s%s" % (r["i"], r["method"], (str(r["status"]) if not r["error"] else "ERR"),
                                                      r["length"], r["ms"], r["url"], ("  <" + r["error"] + ">") if r["error"] else "")
           for r in rows]
    log.append("[汇总] %d 条请求，%d 条出错，耗时 %d ms；状态码分布 %s；不同长度 %s" % (
        len(rows), errors, total_ms, status_counts, sorted(lengths)))
    payload = {"ok": ok, "total": len(rows), "error_count": errors, "total_ms": total_ms,
               "status_counts": status_counts, "lengths": sorted(lengths), "rows": rows}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())