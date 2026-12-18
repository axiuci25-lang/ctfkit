#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""browser_history.py — 解析 Chrome/Edge/Chromium 或 Firefox 的浏览器历史库（CTFkit · 取证 forensics 原创 · 第 14 轮）

取证题常见物证：Chromium 系 `History`（SQLite，urls/visits/downloads 表）或 Firefox 的 `places.sqlite`（moz_places 表）。
工具会把库复制到临时文件再只读打开（不锁原文件），自动识别两种格式，把 Chrome 时间戳（1601 纪元微秒）换算成 UTC 时间。

用法示例：
    python scripts/forensics/browser_history.py --file History
    python scripts/forensics/browser_history.py --file places.sqlite --limit 30 --json
"""
import argparse
import datetime
import json
import os
import shutil
import sqlite3
import sys
import tempfile

CHROME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def chrome_time(us):
    try:
        return (CHROME_EPOCH + datetime.timedelta(microseconds=int(us or 0))).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def unix_us(us):
    try:
        return datetime.datetime.fromtimestamp(int(us or 0) / 1e6, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def main():
    ap = argparse.ArgumentParser(description="解析 Chromium History / Firefox places.sqlite 的访问记录与下载记录",
                                 epilog="示例: browser_history.py --file History --limit 20 --json")
    ap.add_argument("--file", required=True, help="History 或 places.sqlite（SQLite 文件）")
    ap.add_argument("--limit", type=int, default=20, help="最多列出多少条 URL（按访问次数/时间排序，默认 20）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    tmpdir = tempfile.mkdtemp(prefix="ctfkit-bh-")
    tmpdb = os.path.join(tmpdir, "db.sqlite")
    try:
        shutil.copy2(a.file, tmpdb)
        for ext in ("-wal", "-shm"):
            if os.path.isfile(a.file + ext):
                shutil.copy2(a.file + ext, tmpdb + ext)
        con = sqlite3.connect("file:%s?mode=ro&immutable=1" % tmpdb.replace("\\", "/"), uri=True)
        con.row_factory = sqlite3.Row
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        urls, downloads, kind = [], [], None
        if "urls" in tables:  # Chromium
            kind = "chromium"
            rows = con.execute("SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY visit_count DESC, last_visit_time DESC LIMIT ?", (a.limit,)).fetchall()
            for r in rows:
                urls.append({"url": r["url"], "title": r["title"] or "", "visits": r["visit_count"],
                             "last_visit": chrome_time(r["last_visit_time"])})
            if "downloads" in tables:
                try:
                    for r in con.execute("SELECT target_path, tab_url, total_bytes, start_time FROM downloads ORDER BY start_time DESC LIMIT ?", (a.limit,)).fetchall():
                        downloads.append({"target_path": r["target_path"], "url": r["tab_url"] or "", "bytes": r["total_bytes"] or 0,
                                          "start": chrome_time(r["start_time"])})
                except Exception:
                    pass
        elif "moz_places" in tables:  # Firefox
            kind = "firefox"
            rows = con.execute("SELECT url, title, visit_count, last_visit_date FROM moz_places WHERE hidden=0 OR hidden IS NULL ORDER BY visit_count DESC, last_visit_date DESC LIMIT ?", (a.limit,)).fetchall()
            for r in rows:
                urls.append({"url": r["url"], "title": r["title"] or "", "visits": r["visit_count"],
                             "last_visit": unix_us(r["last_visit_date"])})
        else:
            con.close()
            return fail("不是 Chromium History 或 Firefox places.sqlite（没有 urls / moz_places 表）；表: %s" % sorted(tables)[:12])
        con.close()
    except sqlite3.DatabaseError as e:
        return fail("SQLite 解析失败（文件损坏或不是 SQLite）: %s" % e)
    except Exception as e:
        return fail("读取失败: %s" % e)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    log = ["[浏览器历史] %s | 类型=%s | 列出 %d 条 | 下载 %d 条" % (os.path.basename(a.file), kind, len(urls), len(downloads))]
    for u in urls:
        log.append("  %-4d次  %s  | %s  (%s)" % (u["visits"], u["url"][:90], u["title"][:50], u["last_visit"]))
    for d in downloads:
        log.append("  [下载] %s <- %s (%d B, %s)" % (d["target_path"], d["url"][:60], d["bytes"], d["start"]))
    payload = {"ok": True, "kind": kind, "url_count": len(urls), "urls": urls, "downloads": downloads}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())