#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cors_probe.py — CORS 跨域配置探测（CTFkit 原创 · web 扩展）

带一个伪造 Origin 发请求，看响应回什么 Access-Control-Allow-Origin / -Credentials：
  GET  + Origin            → 看普通请求是否放行任意源
  OPTIONS + Origin + ACRM  → 看预检是否放行、允许哪些方法
判定：ACAO=*（任意源可读） / ACAO 反射了我们给的 Origin（任意源被信任） / 反射+ACAC:true（最高危，带凭据可读）。

用法示例：
    python scripts/web/21_extra/cors_probe.py --url http://127.0.0.1:8899/api/user
"""
import argparse
import json
import sys
import urllib.error
import urllib.request

DEFAULT_ORIGIN = "http://evil.example"


def hget(headers, name):
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return ""


def req(url, method, headers, timeout):
    r = urllib.request.Request(url, method=method, headers=headers)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:
        return 0, {"x-error": "%s: %s" % (type(e).__name__, e)}


def main():
    ap = argparse.ArgumentParser(description="CORS 配置探测：带伪造 Origin 发 GET 与 OPTIONS 预检，判定是否任意源可读/带凭据",
                                 epilog="示例: cors_probe.py --url http://127.0.0.1:8899/api/user")
    ap.add_argument("--url", required=True, help="目标 URL")
    ap.add_argument("--origin", default=DEFAULT_ORIGIN, help="伪造的 Origin 头（默认 http://evil.example）")
    ap.add_argument("--timeout", type=float, default=5, help="超时秒数（默认 5）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    st, hd = req(a.url, "GET", {"Origin": a.origin, "User-Agent": "CTFkit-cors/1.0"}, a.timeout)
    if st == 0:
        msg = "请求失败: %s" % hd.get("x-error", "")
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    pst, phd = req(a.url, "OPTIONS", {
        "Origin": a.origin, "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "content-type", "User-Agent": "CTFkit-cors/1.0"}, a.timeout)
    g_acao, g_acac = hd.get("access-control-allow-origin", ""), hd.get("access-control-allow-credentials", "")
    p_acao, p_acac = phd.get("access-control-allow-origin", ""), phd.get("access-control-allow-credentials", "")
    p_methods = phd.get("access-control-allow-methods", "")
    findings = []
    for tag, acao, acac in (("GET", g_acao, g_acac), ("OPTIONS", p_acao, p_acac)):
        if not acao:
            continue
        reflected = acao.strip() == a.origin or acao.strip() == "*" and False
        if acao.strip() == "*":
            findings.append("%s: ACAO=* → 任意源都能读响应（不能带 Cookie）" % tag)
        elif acao.strip() == a.origin:
            if acac.strip().lower() == "true":
                findings.append("%s: ACAO 反射了伪造 Origin 且 ACAC=true → 高危：任意源带凭据可读" % tag)
            else:
                findings.append("%s: ACAO 反射了伪造 Origin → 任意源可读（无凭据）" % tag)
    if not findings:
        findings.append("未发现明显 CORS 放宽（GET ACAO=%r, OPTIONS ACAO=%r）" % (g_acao, p_acao))
    log = ["[CORS] %s" % a.url,
           "  GET     status=%d ACAO=%r ACAC=%r" % (st, g_acao, g_acac),
           "  OPTIONS status=%d ACAO=%r ACAC=%r methods=%r" % (pst, p_acao, p_acac, p_methods)]
    log += ["  [!] " + f for f in findings]
    payload = {"ok": True, "url": a.url, "origin": a.origin,
               "get": {"status": st, "acao": g_acao, "acac": g_acac},
               "options": {"status": pst, "acao": p_acao, "acac": p_acac, "methods": p_methods},
               "findings": findings}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())