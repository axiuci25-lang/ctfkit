#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
"""
抓包重放 —— 把 Burp 里复制的那坨原文直接重放、批量改、看差异
------------------------------------------------------------------
Burp 右键 Copy to file / 或直接从 Repeater 复制原文，存成 .txt。
本脚本解析它，然后把 payload 塞进指定参数重发，一次看所有变体的差异。
"""
import argparse, urllib.parse

def load_req(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()

def main():
    ap = argparse.ArgumentParser(
        description="抓包重放：读 Burp 原文，替换参数值批量重发并对比。",
        epilog="例：python 08_transport/raw_replay.py --file req.txt --param id --value \"1' AND 1=2-- -\"")
    ap.add_argument("--file", required=True, help="Burp 原文文件（首行请求行）")
    ap.add_argument("--param", help="要替换的参数名；不给就只原样重发")
    ap.add_argument("--value", action="append", help="替换成的值，可写多次，一次比完")
    ap.add_argument("--where", choices=["auto", "query", "body", "header"], default="auto",
                    help="参数在哪：默认自动找（先 URL 后请求体）")
    ap.add_argument("--proxy", help="代理")
    ap.add_argument("--timeout", type=float, default=10, help="超时秒数")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    req = parse_raw_request(load_req(a.file))
    if not req:
        die("解析不了这个文件。首行必须是 'GET /path HTTP/1.1'，后面跟空行和请求体")
    info("%s %s" % (req["method"], req["url"]))

    # 先打一次原始请求当基线，否则只有一个 payload 时无从对比
    r0 = http(req["url"], method=req["method"], data=(req["body"] or None),
              headers=req["headers"], proxy=a.proxy, timeout=a.timeout)
    if r0.status == 0:
        die("原始请求就失败了，先确认目标活着")
    base = r0.text or ""
    info("基线：状态 %s 长度 %d" % (r0.status, r0.length))

    variants = a.value or [None]
    rows, out = [], []
    rows.append(["原始", r0.status, r0.length, "%.2fs" % r0.elapsed, "1.000"])

    for v in variants:
        url, body = req["url"], req["body"]
        if v is not None and a.param:
            done = False
            u = urllib.parse.urlparse(url)
            qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
            if a.where in ("auto", "query") and a.param in qs:
                qs[a.param] = [v]
                url = u._replace(query=urllib.parse.urlencode(qs, doseq=True)).geturl()
                done = True
            if not done and a.where in ("auto", "body") and body:
                try:
                    f = urllib.parse.parse_qs(body, keep_blank_values=True)
                    if a.param in f:
                        f[a.param] = [v]
                        body = urllib.parse.urlencode(f, doseq=True)
                        done = True
                except Exception:
                    pass
            if not done:
                warn("参数 %s 在 %s 里没找到，这一次原样重发" % (a.param, a.where))
        r = http(url, method=req["method"], data=(body or None), headers=req["headers"],
                 proxy=a.proxy, timeout=a.timeout)
        if r.status == 0:
            bad("请求失败")
            continue
        simi = "%.3f" % sim(base, r.text or "")
        rows.append([("原始" if v is None else v[:24] + ("…" if len(v) > 24 else "")),
                     r.status, r.length, "%.2fs" % r.elapsed, simi])
        out.append({"value": v, "status": r.status, "length": r.length,
                    "elapsed": round(r.elapsed, 3), "sim": simi})

    print()
    table(rows, ["payload", "状态", "长度", "耗时", "与原始相似度"])
    print()
    if len(rows) > 1:
        lens = [o["length"] for o in out]
        if max(lens) - min(lens) > 30:
            ok("长度有明显差异（%d ~ %d），这个参数很可能有注入" % (min(lens), max(lens)))
        else:
            warn("各变体长度几乎一样，可能没注入，或结果被缓存/统一错误页盖掉了")
    if a.json:
        json_out({"request": {"method": req["method"], "url": req["url"]}, "results": out})

if __name__ == "__main__":
    main()
