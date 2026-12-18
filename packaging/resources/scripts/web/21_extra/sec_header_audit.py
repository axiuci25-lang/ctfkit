#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sec_header_audit.py — 响应安全头 / Cookie 标志审计（CTFkit 原创 · web 扩展）

GET 一个 URL，检查一大票常见安全响应头是否缺失/配置不当，并审计 Set-Cookie 的 HttpOnly/Secure/SameSite：
  CSP / X-Frame-Options（或 CSP frame-ancestors）/ X-Content-Type-Options=nosniff /
  Referrer-Policy / Strict-Transport-Security / Permissions-Policy
  泄露类：Server、X-Powered-By 暴露版本
给一个 0–100 的粗分与缺项清单（信息用途，不是严格测评）。

用法示例：
    python scripts/web/21_extra/sec_header_audit.py --url http://127.0.0.1:8899/
"""
import argparse
import json
import sys
import urllib.error
import urllib.request


def audit(h):
    present, missing, leaks, cookie_issues = [], [], [], []
    get = lambda k: h.get(k.lower(), "")
    if get("content-security-policy"):
        present.append("Content-Security-Policy")
    else:
        missing.append("Content-Security-Policy")
    xfo, csp = get("x-frame-options"), get("content-security-policy")
    if xfo or "frame-ancestors" in csp:
        present.append("X-Frame-Options / frame-ancestors")
    else:
        missing.append("X-Frame-Options（或 CSP frame-ancestors）")
    if get("x-content-type-options").strip().lower() == "nosniff":
        present.append("X-Content-Type-Options")
    else:
        missing.append("X-Content-Type-Options: nosniff")
    if get("referrer-policy"):
        present.append("Referrer-Policy")
    else:
        missing.append("Referrer-Policy")
    if get("strict-transport-security"):
        present.append("Strict-Transport-Security")
    else:
        missing.append("Strict-Transport-Security（仅 HTTPS 站点需要）")
    if get("permissions-policy"):
        present.append("Permissions-Policy")
    for k in ("server", "x-powered-by", "x-aspnet-version"):
        if get(k):
            leaks.append("%s: %s" % (k, get(k)))
    cookies = h.get("__cookies__", [])
    for c in cookies:
        name = c.split("=")[0].strip()
        low = c.lower()
        miss = []
        if "httponly" not in low:
            miss.append("HttpOnly")
        if "secure" not in low:
            miss.append("Secure")
        if "samesite" not in low:
            miss.append("SameSite")
        if miss:
            cookie_issues.append({"cookie": name, "missing": miss})
    score = 100 - 15 * min(len(missing), 4) - 10 * len(cookie_issues) - 8 * len(leaks)
    score = max(0, min(100, score))
    grade = "A" if score >= 85 else ("B" if score >= 65 else ("C" if score >= 40 else "D"))
    return {"present": present, "missing": missing, "leaks": leaks, "cookie_issues": cookie_issues,
            "score": score, "grade": grade}


def main():
    ap = argparse.ArgumentParser(description="响应安全头 / Cookie 标志审计：缺项、信息泄露、Cookie 的 HttpOnly/Secure/SameSite",
                                 epilog="示例: sec_header_audit.py --url http://127.0.0.1:8899/")
    ap.add_argument("--url", required=True, help="目标 URL")
    ap.add_argument("--timeout", type=float, default=5, help="超时秒数（默认 5）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        with urllib.request.urlopen(urllib.request.Request(a.url, headers={"User-Agent": "CTFkit-hdr/1.0"}), timeout=a.timeout) as resp:
            status = resp.status
            hd = {k.lower(): v for k, v in resp.headers.items()}
            hd["__cookies__"] = list(resp.headers.get_all("Set-Cookie") or [])
    except urllib.error.HTTPError as e:
        status = e.code
        hd = {k.lower(): v for k, v in e.headers.items()}
        hd["__cookies__"] = list(e.headers.get_all("Set-Cookie") or [])
    except Exception as e:
        msg = "请求失败: %s: %s" % (type(e).__name__, e)
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    res = audit(hd)
    log = ["[审计] %s  status=%d  评分 %d（%s）" % (a.url, status, res["score"], res["grade"]),
           "  已有: " + (", ".join(res["present"]) or "-"),
           "  缺失: " + (", ".join(res["missing"]) or "-")]
    if res["leaks"]:
        log.append("  泄露: " + "; ".join(res["leaks"]))
    for ci in res["cookie_issues"]:
        log.append("  Cookie %s 缺: %s" % (ci["cookie"], ", ".join(ci["missing"])))
    payload = {"ok": True, "url": a.url, "status": status, **res}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())