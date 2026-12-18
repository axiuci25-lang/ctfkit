#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
"""
payload 体检 —— 发出去之前先自己检查一遍
------------------------------------------------------------------
你的 payload 八成不是"被 WAF 拦了"，而是"压根没送到"：
空格没编码、引号被吃掉、注释符被截断、长度超了。
本脚本逐项体检，并给出可直接粘贴的编码版本。
"""
import argparse, urllib.parse

def main():
    ap = argparse.ArgumentParser(
        description="payload 体检：检查空格/引号/注释/长度，输出多种编码版本。",
        epilog="例：python 10_defense/payload_lint.py --payload \"1' UNION SELECT 1,2,3-- -\"")
    ap.add_argument("--payload", default="1' OR '1'='1' -- -", help="要检查的 payload，默认一个常见串")
    ap.add_argument("--type", choices=["url", "json", "form", "header"], default="url",
                    help="要塞进哪里：url 参数 / json 值 / 表单 / 请求头，默认 url")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    p = a.payload
    issues, tips = [], []

    if len(p) > 512:
        issues.append(("长度", "超过 512 字符（%d），很多中间件会截断" % len(p)))
    if " " in p:
        tips.append(("空格", "URL 里会变成 + 或 %20；要保留原文可换 /**/ 或 %09"))
    if "'" in p and a.type == "url":
        tips.append(("单引号", "URL 里要编码成 %27，否则可能在传输层就被吃掉"))
    if '"' in p and a.type == "json":
        issues.append(("双引号", "JSON 值里的双引号必须转义，否则整包解析失败"))
    if "--" in p and not p.rstrip().endswith(("-", "#")):
        tips.append(("注释符", "MySQL 的 -- 后面必须跟空格，写成 -- - 才有效"))
    low = p.lower()
    for kw in ("union", "select", "sleep", "information_schema"):
        if kw in low:
            tips.append(("关键词", "含 %s —— 被拦就先跑 06_bypass/keyword_mutate.py 换写法" % kw))
            break
    if ";" in p:
        tips.append(("分号", "堆叠注入在 PDO/mysqli 默认配置下不生效"))

    enc = [
        ("原文", p),
        ("URL 编码", urllib.parse.quote(p, safe="")),
        ("双重编码", urllib.parse.quote(urllib.parse.quote(p, safe=""), safe="")),
        ("空格换注释", p.replace(" ", "/**/")),
        ("空格换 %09", p.replace(" ", "%09")),
        ("十六进制(整体)", ("0x" + p.encode("utf-8").hex()) if len(p) < 200 else "（太长，略）"),
    ]

    if a.json:
        json_out({"payload": p, "type": a.type, "len": len(p),
                  "issues": [{"item": i, "detail": d} for i, d in issues],
                  "tips": [{"item": i, "detail": d} for i, d in tips],
                  "encodings": dict(enc)})
        return

    print()
    print(BOLD + ("原文（%d 字符）" % len(p)) + RESET)
    print("  " + p)
    print()
    if issues:
        bad("有 %d 个会让它送不到的问题：" % len(issues))
        for i, d in issues:
            print("  · [%s] %s" % (i, d))
        print()
    if tips:
        warn("%d 条提醒（不一定要改，看目标怎么解析）：" % len(tips))
        for i, d in tips:
            print("  · [%s] %s" % (i, d))
        print()
    if not issues and not tips:
        ok("没发现明显问题，可以直接发")
        print()
    print(BOLD + "可选编码" + RESET)
    for k, v in enc:
        print("  %-14s %s" % (k, v))
    print()
    print(DIM + "提示：先确认「原样能不能送到」，再考虑「到了会不会被拦」——顺序反了会白折腾一小时" + RESET)

if __name__ == "__main__":
    main()
