#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lab_patrol.py — 本地靶场定时巡检（CTFkit · automation · 定时巡检，原创 stdlib）

针对本地 SQL 注入靶场 scripts/web/lab/vuln_lab.py（默认 http://127.0.0.1:8899）的一键巡检：
逐个 GET 默认漏洞端点，记录状态码 / 耗时 / 响应 SHA-256；带 --snapshot 时对比上次指纹，
能发现「靶场内容变了 / 端点挂了 / 某路径被改动」。比 lab_smoke.py 多了指纹快照与变更对比。

用法示例：
    python scripts/automation/lab_patrol.py --base http://127.0.0.1:8899 --snapshot lab_snap.json
    python scripts/automation/lab_patrol.py --base http://127.0.0.1:8899 --paths '/,/vuln/get?id=1' --json
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import watch_url as W  # noqa: E402

DEFAULT_PATHS = "/,/vuln/get?id=1,/vuln/err?id=1,/vuln/bool?id=1,/vuln/nosql?user=admin,/vuln/xss?q=hi,/vuln/cmd?host=127.0.0.1,/vuln/path?file=readme.txt,/vuln/ssrf?url=http://example.com/"


def join(base, path):
    if path.startswith("http://") or path.startswith("https://"):
        return path
    if not path.startswith("/"):
        path = "/" + path
    return base.rstrip("/") + path


def main():
    ap = argparse.ArgumentParser(description="本地靶场定时巡检：GET vuln_lab 默认漏洞端点，记录指纹；带 --snapshot 对比变更",
                                 epilog="示例: lab_patrol.py --base http://127.0.0.1:8899 --snapshot lab_snap.json")
    ap.add_argument("--base", default="http://127.0.0.1:8899", help="靶场 base URL（默认 http://127.0.0.1:8899）")
    ap.add_argument("--paths", default=DEFAULT_PATHS, help="路径列表（逗号/换行分隔；留空默认 9 个 vuln_lab 端点）")
    ap.add_argument("--snapshot", default="", help="指纹快照 JSON 路径（存在→对比变更并更新）")
    ap.add_argument("--timeout", type=float, default=3.0, help="单个请求超时秒数（默认 3）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(__import__("json").dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    raw = a.paths if str(a.paths).strip() else DEFAULT_PATHS
    paths = []
    for p in raw.replace("，", ",").replace(";", ",").replace("；", ",").replace("\n", ",").split(","):
        p = p.strip()
        if p and p not in paths:
            paths.append(p)
    if not paths:
        return fail("没有有效路径")
    urls = [join(a.base, p) for p in paths]
    try:
        snap = W.load_snapshot(a.snapshot) if a.snapshot else None
        results, _ = W.check_urls(urls, timeout=a.timeout, method="GET", snapshot_path=(a.snapshot or None), snapshot=snap)
    except (ValueError, OSError) as e:
        return fail("快照读写失败: %s" % e)
    checks = []
    for p, r in zip(paths, results):
        checks.append({"path": p, "url": r["url"], "status": r["status"], "ok": r["ok"], "ms": r["ms"],
                       "length": r["length"], "sha256": r["sha256"], "first_seen": r["first_seen"],
                       "changed": r["changed"], "error": r["error"]})
    ok_count = sum(1 for c in checks if c["ok"])
    changed_count = sum(1 for c in checks if c["changed"])
    all_ok = ok_count == len(checks) and changed_count == 0
    payload = {"ok": all_ok, "base": a.base, "total": len(checks), "ok_count": ok_count,
               "changed_count": changed_count, "snapshot": a.snapshot or None, "checks": checks}
    if a.json:
        import json
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        lines = []
        for c in checks:
            tag = "OK " if c["ok"] else ("ERR" if not c["status"] else "BAD")
            s = "[%s] %-30s %-4s %5dms sha=%s" % (tag, c["path"], (str(c["status"]) if c["status"] else "-"), c["ms"], c["sha256"][:12] or "-")
            if c["first_seen"]:
                s += "  [首次记录]"
            if c["changed"]:
                s += "  [变更:" + ",".join(c["changed"]) + "]"
            if c["error"]:
                s += "  [错误:" + c["error"][:60] + "]"
            lines.append(s)
        lines.append("[靶场巡检] %d/%d 健康，%d 个变更（base=%s）" % (ok_count, len(checks), changed_count, a.base))
        if ok_count == 0:
            lines.append("[提示] 如果靶场没起：python scripts/web/lab/vuln_lab.py（默认 127.0.0.1:8899）")
        print("\n".join(lines))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())