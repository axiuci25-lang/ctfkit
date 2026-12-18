#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
"""
手工发包 —— 一条命令把任意位置塞进去，比开浏览器翻半天快
------------------------------------------------------------------
三个入口：URL 参数(-p)、请求头(-H)、请求体(-d)。
每发一次都打印 状态/长度/耗时，可以拿来手动试 payload。
"""
import argparse, json, urllib.parse

def main():
    ap = argparse.ArgumentParser(
        description="手工发包：把 payload 塞进参数/头/请求体，看响应状态、长度、耗时。",
        epilog="例：python 08_transport/req_send.py --url http://t/page --p id=\"1' AND 1=2-- -\"")
    ap.add_argument("--url", required=True, help="目标 URL")
    ap.add_argument("--method", default=None, help="GET/POST，默认按有没有 -d 自动判断")
    ap.add_argument("-p", "--param", action="append", help="URL 参数 key=value，可写多次")
    ap.add_argument("-H", "--header", action="append", help="请求头 'K: V'，可写多次")
    ap.add_argument("-d", "--data", help="请求体（表单或原始文本）")
    ap.add_argument("--json-body", dest="json_body", help="JSON 请求体（字符串）")
    ap.add_argument("--cookie", help="Cookie")
    ap.add_argument("--proxy", help="代理，如 http://127.0.0.1:8080")
    ap.add_argument("--timeout", type=float, default=10, help="超时秒数")
    ap.add_argument("--retries", type=int, default=0, help="失败重试次数")
    ap.add_argument("--follow", action="store_true", help="跟随重定向")
    ap.add_argument("--show", choices=["head", "body", "both"], default="both", help="打印哪些内容")
    ap.add_argument("--max-body", type=int, default=1200, help="响应体最多打印多少字符")
    ap.add_argument("--raw", help="只打印响应体（方便管道给别的工具）")
    a = ap.parse_args()

    qs = []
    for item in (a.param or []):
        if "=" not in item:
            die("参数要写成 key=value：%r" % item)
        k, v = item.split("=", 1)
        qs.append((k, v))
    if qs:
        sep = "&" if "?" in a.url else "?"
        a.url = a.url + sep + urllib.parse.urlencode(qs)

    hd = {}
    for h in (a.header or []):
        if ":" not in h:
            die("请求头要写成 'K: V'：%r" % h)
        k, v = h.split(":", 1)
        hd[k.strip()] = v.strip()
    if a.cookie:
        hd["Cookie"] = a.cookie

    method = a.method or ("POST" if (a.data or a.json_body) else "GET")
    data = a.data
    if a.json_body:
        data = a.json_body
        hd.setdefault("Content-Type", "application/json")

    info("%s %s" % (method, a.url))
    r = http(a.url, method=method, data=data, headers=hd, proxy=a.proxy,
             timeout=a.timeout, retries=a.retries, allow_redirects=a.follow)
    if r.status == 0:
        die("请求失败（连不上/超时）。先确认目标活着，或加 --proxy 看是不是被拦")

    if a.raw:
        print(r.text or "")
        return

    print()
    table([["状态", r.status], ["长度", r.length], ["耗时", "%.3fs" % r.elapsed],
           ["重定向", "是" if r.headers.get("location") else "否"]], ["项", "值"])
    if a.show in ("head", "both") and r.headers:
        print()
        print(BOLD + "响应头" + RESET)
        for k, v in r.headers.items():
            print("  %s: %s" % (k, v))
    if a.show in ("body", "both"):
        t = r.text or ""
        print()
        print(BOLD + ("响应体（%d 字节）" % r.length) + RESET)
        print(t[:a.max_body] + ("\n…（截断，共 %d 字节，用 --max-body 调大）" % r.length if len(t) > a.max_body else ""))

if __name__ == "__main__":
    main()
