#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""param_pollution.py — HTTP 参数污染（HPP）变体生成（CTFkit 原创 · web 扩展 · 第 12 轮）

给 URL 里某个参数和要注入的值，生成 6 种同名/多值/编码混淆变体（不实际发请求，离线生成 payload 清单）：
  duplicated   追加同名参数（a=1&a=2）
  replaced     替换原值（a=2）
  array-bracket  a[]=1&a[]=2
  indexed      a[0]=1&a[1]=2
  encoded-sep  a=1%26a%3D2
  comma        a=1%2C2

用法示例：
    python scripts/web/21_extra/param_pollution.py --url "http://127.0.0.1:8899/vuln?name=1&id=1" --param id --value 2
"""
import argparse
import json
import sys
import urllib.parse


def main():
    ap = argparse.ArgumentParser(description="HTTP 参数污染变体生成：同名追加/替换/数组括号/下标/编码分隔符/逗号 6 种",
                                 epilog="示例: param_pollution.py --url \"http://x/p?a=1\" --param a --value 2")
    ap.add_argument("--url", required=True, help="原始 URL（可带查询串）")
    ap.add_argument("--param", required=True, help="要污染的查询参数名")
    ap.add_argument("--value", required=True, help="要注入的值")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    u = urllib.parse.urlsplit(a.url)
    pairs = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
    old = next((v for k, v in pairs if k == a.param), "")
    others = [(k, v) for k, v in pairs if k != a.param]
    p, v = a.param, a.value

    def build(pairs2):
        q = urllib.parse.urlencode(pairs2)
        return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, q, ""))

    spec = [
        ("duplicated", [(k, x) for k, x in pairs] + [(p, v)]),
        ("replaced", [(k, (v if (k == p) else x)) for k, x in pairs] or [(p, v)]),
        ("array-bracket", others + [(p + "[]", old or ""), (p + "[]", v)]),
        ("indexed", others + [(p + "[0]", old or ""), (p + "[1]", v)]),
        ("encoded-sep", others + [(p, (old + "&" + p + "=" + v) if old != "" else ("&" + p + "=" + v))]),
        ("comma", others + [(p, (old + "," + v) if old != "" else v)]),
    ]
    variants = [{"style": name, "query": urllib.parse.urlencode(pr), "url": build(pr)} for name, pr in spec]
    out = {"ok": True, "url": a.url, "param": p, "old": old, "value": v, "variant_count": len(variants), "variants": variants}
    log = ["[HPP] 参数 %s（原值 %r → 注入 %r）生成 %d 个变体：" % (p, old, v, len(variants))]
    log += ["  %-14s %s" % (x["style"], x["url"]) for x in variants]
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())