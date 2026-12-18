#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lab_smoke.py — 本地靶场健康巡检（CTFkit · automation 方向 · 靶场批量调度）

给一个 base URL 和一组路径，逐个 GET 并判定是否「活着」（2xx/3xx），汇总成一张巡检表。
常见用途：起好本地 SQL 注入靶场（scripts/web/lab/vuln_lab.py，默认 http://127.0.0.1:8899）后，
先跑一遍确认首页/各漏洞端点都能正常返回，再交给批量脚本。

用法示例：
    python scripts/automation/lab_smoke.py --base http://127.0.0.1:8899 --paths "/,/vuln/get?id=1"
"""
import argparse
import json
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_PATHS = "/,/vuln/get?id=1"


def join(base, path):
    if path.startswith("http://") or path.startswith("https://"):
        return path
    if not path.startswith("/"):
        path = "/" + path
    return base.rstrip("/") + path


def main():
    ap = argparse.ArgumentParser(description="本地靶场健康巡检：逐个 GET 路径，判定 2xx/3xx 为健康，输出巡检表与汇总",
                                 epilog="示例: lab_smoke.py --base http://127.0.0.1:8899 --paths \"/,/vuln/get?id=1\"")
    ap.add_argument("--base", default="http://127.0.0.1:8899", help="靶场 base URL（默认 http://127.0.0.1:8899）")
    ap.add_argument("--paths", default=DEFAULT_PATHS, help="路径列表（逗号或换行分隔，默认 /,/vuln/get?id=1）")
    ap.add_argument("--timeout", type=float, default=3, help="单个请求超时秒数（默认 3）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    paths = [p.strip() for p in a.paths.replace("，", ",").replace(";", ",").replace("；", ",").replace("\n", ",").split(",") if p.strip()]
    if not paths:
        print(json.dumps({"ok": False, "error": "没有有效路径"}, ensure_ascii=False) if a.json else "[!] 没有有效路径")
        return 2
    checks = []
    for p in paths:
        url = join(a.base, p)
        t0 = time.time()
        status, ok, err = 0, False, ""
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "CTFkit-auto/1.0"}), timeout=a.timeout) as resp:
                status = resp.status
                resp.read()
        except urllib.error.HTTPError as e:
            status = e.code
        except Exception as e:
            err = "%s" % type(e).__name__
        ok = 200 <= status < 400
        checks.append({"path": p, "url": url, "status": status, "ok": ok, "ms": int((time.time() - t0) * 1000), "error": err})
    ok_n = sum(1 for c in checks if c["ok"])
    all_ok = ok_n == len(checks)
    log = ["[%s] %-28s %s %5d ms %s" % ("OK " if c["ok"] else "ERR", c["path"], (str(c["status"]) if c["status"] else "-"), c["ms"], c["error"])
           for c in checks]
    log.append("[巡检] %d/%d 健康（base=%s）" % (ok_n, len(checks), a.base))
    payload = {"ok": all_ok, "base": a.base, "total": len(checks), "ok_count": ok_n, "checks": checks}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())