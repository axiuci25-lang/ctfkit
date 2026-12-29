# -*- coding: utf-8 -*-
"""ssti_scan.py —— 模板注入 SSTI（小白版：只填一个 URL）

模板引擎会把 7 乘 7 算成 49。如果页面回显 49，说明你的输入被当代码算了。
不同引擎语法不同，脚本会把 6 种外壳都试一遍，命中哪个就能反推引擎：
  双花括号      -> Jinja2 / Twig / Nunjucks
  美元花括号    -> Freemarker / JSP EL / Thymeleaf
  井号花括号    -> Ruby / Thymeleaf
  尖括号百分号  -> ERB / EJS
  at 加括号     -> Razor
  星号花括号    -> Thymeleaf 选择器
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "..", "scripts", "web")))
from vuln_common import *   # noqa: F401,F403


def scan(args):
    p = mk_probe(args)
    if not args.quiet:
        info(param_line(p))
    rows = []
    for param in p.params:
        base = p.baseline(param)
        if base.status == 0:
            bad("参数 %s 请求失败，跳过" % param)
            continue
        hit = False
        for name, pl in SSTI_PAYLOADS:
            r = p.send(param, pl)
            if r.status == 0:
                continue
            want = "7777777" if "7*" in pl and "'7'" in pl else "49"
            # 页面文案自身可能带 "49"，所以看命中次数是否比基线多（或基线没有却出现了）
            if want in r.text and r.text.count(want) > (base.text or "").count(want):
                rows.append(verdict("high", "ssti", "模板注入（%s）" % name,
                                    param, pl, snippet(r.text, want, 56)))
                ok("%s：%s 算出 %s" % (param, name, want))
                hit = True
                break
        if not hit:
            warn("%s：6 种模板语法都没被求值" % param)
    return rows


def main():
    ap = base_parser("模板注入扫描：只填 --url，6 种引擎语法自动试")
    a = ap.parse_args()
    return done(scan(a), a, "SSTI 结论")


if __name__ == "__main__":
    sys.exit(main())
