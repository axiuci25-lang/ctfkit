#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
"""
WAF 指纹识别 —— 先确认对面有没有门神，再决定怎么绕
------------------------------------------------------------------
同一个 payload：正常请求回正常页面，带特征的请求被 403 / 被改写 / 被拖慢，
这三件事就是 WAF 在打手势。认出厂商比乱试绕过有用得多。
"""
import argparse, urllib.parse

SIGS = [
    ("Cloudflare",   ["cloudflare", "cf-ray", "__cf_bm", "attention required"]),
    ("ModSecurity",  ["modsecurity", "mod_security", "not acceptable", "406 not acceptable"]),
    ("AWS WAF",      ["awswaf", "request blocked", "x-amzn-requestid"]),
    ("阿里云盾",      ["aliyun", "yundun", "errors.aliyun.com", "aliyundun"]),
    ("腾讯云 WAF",   ["tencent", "waf.tencent", "qcloud"]),
    ("安全狗",        ["safedog", "安全狗"]),
    ("长亭雷池",      ["chaitin", "safeline", "雷池"]),
    ("360 网站卫士",  ["360wzws", "wangzhan.360"]),
    ("UCloud",       ["ucloud", "waf"]),
    ("F5 BIG-IP",    ["big-ip", "the requested url was rejected"]),
    ("Imperva",      ["incapsula", "imperva", "_incap_ses"]),
    ("Akamai",       ["akamai", "reference #", "akamai ghost"]),
]
BLOCK_HINT = ["blocked", "forbidden", "denied", "illegal", "not acceptable",
              "拦截", "禁止", "非法", "安全策略", "访问受限", "waf"]

ATTACK = ["' OR 1=1-- -", "UNION SELECT NULL,NULL,NULL-- -",
          "<script>alert(1)</script>", "../../etc/passwd", "1 AND SLEEP(2)"]

def waf_hint(r, base):
    why = []
    for name, keys in SIGS:
        blob = (r.text or "").lower() + " " + " ".join("%s:%s" % kv for kv in (r.headers or {}).items()).lower()
        for k in keys:
            if k in blob:
                why.append("特征:" + name)
                break
    for h in BLOCK_HINT:
        if h in (r.text or "").lower():
            why.append("文案:" + h)
            break
    if r.status in (403, 406, 429, 503) and r.status != base.status:
        why.append("状态%d" % r.status)
    if base.length and r.length and abs(r.length - base.length) > 200 and r.status == 200:
        why.append("长度突变%d" % (r.length - base.length))
    return why

def main():
    ap = argparse.ArgumentParser(
        description="WAF 指纹识别：对比正常请求与带攻击特征请求的差异，猜对面装了什么门神。",
        epilog="例：python 01_probe/waf_fingerprint.py --url \"http://lab/vuln/get?id=1\"")
    ap.add_argument("--url", required=True, help="目标 URL（带参数），用真实参数才能比出差异")
    ap.add_argument("--param", help="要投毒的参数名，默认取 URL 里第一个参数")
    ap.add_argument("--cookie", help="Cookie")
    ap.add_argument("--header", action="append", help="附加请求头，可多次")
    ap.add_argument("--timeout", type=float, default=10, help="超时秒数，默认 10")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    hd = {}
    for h in (a.header or []):
        if ":" in h:
            k, v = h.split(":", 1)
            hd[k.strip()] = v.strip()
    if a.cookie:
        hd["Cookie"] = a.cookie

    u = urllib.parse.urlparse(a.url)
    qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    if not qs:
        die("URL 没有参数，WAF 无从判断。换个带参数的地址")
    key = a.param or list(qs)[0]
    orig = qs[key][0] if isinstance(qs[key], list) else qs[key]

    base = http(a.url, headers=hd, timeout=a.timeout)
    if base.status == 0:
        die("连不上服务器。先确认服务在跑、地址和端口没写错")
    ok("基线 %d / %dB / %.0fms" % (base.status, base.length, base.elapsed * 1000))

    rows, verdict = [], []
    for atk in ATTACK:
        p = dict(qs)
        p[key] = [orig + atk if orig else atk]
        r = http(u._replace(query=urllib.parse.urlencode(p, doseq=True)).geturl(),
                 headers=hd, timeout=a.timeout)
        why = waf_hint(r, base)
        rows.append([atk, r.status, r.length, ("%.0fms" % (r.elapsed * 1000)), " ".join(why) or "-"])
        verdict += why

    if a.json:
        json_out({"url": a.url, "base": {"status": base.status, "len": base.length},
                  "probes": [{"payload": r[0], "status": r[1], "len": r[2], "why": r[4]} for r in rows],
                  "verdict": sorted(set(verdict))})
        return

    print()
    table(rows, ["payload", "状态", "长度", "耗时", "信号"])
    print()
    hits = sorted(set(v for v in verdict if v.startswith("特征:") or v.startswith("文案:")))
    if any(v.startswith("特征:") for v in verdict):
        name = [v.split(":", 1)[1] for v in verdict if v.startswith("特征:")][0]
        bad("疑似 %s 在拦。绕过方向：06_bypass/encode_layers.py（编码层）或 keyword_mutate.py（换写法）" % name)
    elif verdict:
        warn("有拦截迹象但没认出厂牌：%s" % " ".join(hits))
        warn("先试 06_bypass/space_comment.py 换注释与空白，再试大小写混写")
    else:
        ok("五种攻击特征都没被拦 —— 没有 WAF，或者它只拦特定位置（试试 header_scan.py）")

if __name__ == "__main__":
    main()
