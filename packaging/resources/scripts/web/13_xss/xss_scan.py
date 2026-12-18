# -*- coding: utf-8 -*-
"""xss_scan.py —— 反射型 XSS 扫描（小白版：只填一个 URL）

判断标准只有一条：你发过去的脚本，能不能原样回来。
原样回来 = 确认；被 HTML 编码后回来 = 疑似（列表页/富文本过滤常有）；
编码也回不来 = 大概率有过滤，换下一类漏洞。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from vuln_common import *   # noqa: F401,F403


def scan(args):
    p = mk_probe(args)
    payloads = [x for x in args.payload.split("|") if x] if args.payload else XSS_PAYLOADS
    if not args.quiet:
        info(param_line(p))
    rows = []
    for param in p.params:
        base = p.baseline(param)
        if base.status == 0:
            bad("参数 %s 请求失败，跳过" % param)
            continue
        for name, pl in payloads:
            r = p.send(param, pl)
            if r.status == 0:
                continue
            if reflected(r, pl):
                rows.append(verdict("high", "xss", "反射型 XSS（原样回显）",
                                    param, pl, snippet(r.text, pl, 56)))
                ok("%s：原样回显" % param)
                break
            got = encoded_reflect(r, pl)
            if got:
                rows.append(verdict("mid", "xss", "疑似 XSS（被编码后回显）",
                                    param, pl, "编码成 " + got[:40]))
                break
        else:
            warn("%s：%d 条 payload 都没回来" % (param, len(payloads)))
    return rows


def main():
    ap = base_parser("反射型 XSS 扫描：只填 --url，自动找参数、自动换 payload")
    ap.add_argument("--payload", default="", help="自定义 payload，多个用 | 隔开（一般不用填）")
    a = ap.parse_args()
    return done(scan(a), a, "XSS 结论")


if __name__ == "__main__":
    sys.exit(main())
