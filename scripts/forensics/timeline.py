#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""timeline.py — 目录时间线取证：按修改时间排序文件事件 + 扩展名统计（CTFkit · 取证 forensics 原创 · 第 14 轮）

给一个取证解压出来的目录，快速看「什么文件什么时候被动过、什么类型最多、最早/最晚是谁」。
对时间取证题特别有用（比如恶意脚本比正常文件晚 3 秒落盘、图片修改时间异常等）。

用法示例：
    python scripts/forensics/timeline.py --dir evidence/
    python scripts/forensics/timeline.py --dir evidence/ --sort desc --limit 30 --json
"""
import argparse
import datetime
import json
import os
import sys


def iso(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def main():
    ap = argparse.ArgumentParser(description="目录时间线：按 mtime 排序的文件事件 + 扩展名统计",
                                 epilog="示例: timeline.py --dir evidence --limit 20 --json")
    ap.add_argument("--dir", required=True, help="要扫的目录")
    ap.add_argument("--sort", default="asc", choices=["asc", "desc"], help="按 mtime 升/降序（默认 asc，还原先后顺序）")
    ap.add_argument("--limit", type=int, default=20, help="最多列出事件数（默认 20；0=全部）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isdir(a.dir):
        return fail("目录不存在: %s" % a.dir, 2)
    events = []
    for dp, dns, fns in os.walk(a.dir):
        dns.sort()
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            try:
                st = os.stat(p)
            except OSError:
                continue
            events.append({"path": os.path.relpath(p, a.dir).replace(os.sep, "/"), "mtime": st.st_mtime,
                           "ctime": st.st_ctime, "size": st.st_size, "ext": os.path.splitext(fn)[1].lower() or "(none)"})
    if not events:
        return fail("目录里没有文件: %s" % a.dir, 1)
    events.sort(key=lambda e: e["mtime"], reverse=(a.sort == "desc"))
    ext_stats = {}
    for e in events:
        v = ext_stats.setdefault(e["ext"], [0, 0])
        v[0] += 1
        v[1] += e["size"]
    shown = events if a.limit <= 0 else events[:a.limit]
    shown_out = [{"path": e["path"], "mtime": iso(e["mtime"]), "ctime": iso(e["ctime"]), "size": e["size"], "ext": e["ext"]} for e in shown]
    mtimes = [e["mtime"] for e in events]
    log = ["[时间线] %s | 文件 %d 个 | 最早 %s | 最晚 %s | 排序 %s" % (a.dir, len(events), iso(min(mtimes)), iso(max(mtimes)), a.sort),
           "  扩展名分布: " + ", ".join("%s×%d" % (k, v[0]) for k, v in sorted(ext_stats.items(), key=lambda kv: -kv[1][0])[:10])]
    for e in shown_out:
        log.append("  %s  %8dB  %s" % (e["mtime"], e["size"], e["path"]))
    payload = {"ok": True, "dir": a.dir, "count": len(events), "start": iso(min(mtimes)), "end": iso(max(mtimes)),
               "events": shown_out, "ext_stats": [{"ext": k, "count": v[0], "bytes": v[1]} for k, v in sorted(ext_stats.items(), key=lambda kv: -kv[1][0])]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())