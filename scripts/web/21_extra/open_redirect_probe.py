#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""open_redirect_probe.py — 开放重定向参数探测（CTFkit 原创 · web 扩展 · 第 12 轮）

给一个 URL 和一批常见跳转参数名（next / url / redirect / to / return …），逐个追加外部域值发 GET（不跟随跳转）：
响应 3xx 且 Location 里带我们塞的域名 → 命中「开放重定向」；响应体里原样出现该域名 → 记为 reflected。

用法示例：
    python scripts/web/21_extra/open_redirect_probe.py --url http://127.0.0.1:8899/login
"""
import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_PARAMS = "next,url,redirect,redirect_uri,to,return,continue,view,image,path,goto,target"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    ap = argparse.ArgumentParser(description="开放重定向探测：对 URL 逐个尝试常见跳转参数，看 3xx Location 是否跳到外部域",
                                 epilog="示例: open_redirect_probe.py --url http://127.0.0.1:8899/login")
    ap.add_argument("--url", required=True, help="目标 URL（可带已有查询串）")
    ap.add_argument("--params", default=DEFAULT_PARAMS, help="候选参数名（逗号分隔）")
    ap.add_argument("--payload", default="http://evil.example/", help="外部域 URL 值")
    ap.add_argument("--timeout", type=float, default=5, help="超时秒数（默认 5）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    params = [p.strip() for p in a.params.replace("，", ",").split(",") if p.strip()]
    pay_host = urllib.parse.urlparse(a.payload).netloc
    opener = urllib.request.build_opener(NoRedirect)
    hits, reflected, errs = [], [], []
    u = urllib.parse.urlsplit(a.url)
    base_pairs = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
    for p in params:
        pairs = [(k, v) for k, v in base_pairs if k != p] + [(p, a.payload)]
        test_url = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, urllib.parse.urlencode(pairs), ""))
        req = urllib.request.Request(test_url, headers={"User-Agent": "CTFkit-redir/1.0"})
        try:
            with opener.open(req, timeout=a.timeout) as resp:
                status, hd, body = resp.status, resp.headers, resp.read(4000)
        except urllib.error.HTTPError as e:
            status, hd, body = e.code, e.headers, b""
            try:
                body = e.read(4000)
            except Exception:
                pass
        except Exception as e:
            errs.append("%s: %s" % (p, type(e).__name__))
            continue
        loc = (hd.get("Location") or "") if hd is not None else ""
        if 300 <= status < 400 and pay_host and pay_host in loc:
            hits.append({"param": p, "status": status, "location": loc})
        elif pay_host and pay_host.encode() in body:
            reflected.append({"param": p, "status": status})
    findings = ["参数 %s → 3xx Location 跳到外部域（开放重定向）" % h["param"] for h in hits]
    findings += ["参数 %s → 响应体回显了外部域（疑似反射/拼链接）" % r["param"] for r in reflected]
    out = {"ok": True, "url": a.url, "payload": a.payload, "tested": len(params),
           "hits": hits, "reflected": reflected, "errors": errs, "findings": findings}
    log = ["[开放重定向] %s  试了 %d 个参数" % (a.url, len(params))]
    log += ["  [!] " + f for f in findings] or ["  未发现开放重定向"]
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())