#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""form_extract.py — 从 HTML 里提取表单 / 输入框 / 链接参数（CTFkit 原创 · web 扩展）

给一段 HTML（--html）或 HTML 文件（--file），列出：
  forms: 每个表单的 action / method / 全部 input/select/textarea 的 name+type
  params: 页面所有链接（a href）里的查询参数名去重
  links / scripts: 链接数与脚本 src 列表
找注入点时先看有哪些可控参数与提交入口。

用法示例：
    python scripts/web/21_extra/form_extract.py --file page.html
    python scripts/web/21_extra/form_extract.py --html "<form action=/login><input name=user></form>"
"""
import argparse
import json
import sys
from html.parser import HTMLParser
from urllib.parse import urlparse, parse_qs


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.links = []
        self.scripts = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "form":
            self._cur = {"action": d.get("action", ""), "method": (d.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._cur)
        elif tag in ("input", "select", "textarea", "button"):
            if self._cur is not None and (d.get("name") or tag != "button"):
                self._cur["inputs"].append({"name": d.get("name", ""), "type": d.get("type", tag), "value": d.get("value", "")})
        elif tag == "a" and d.get("href"):
            self.links.append(d["href"])
        elif tag == "script" and d.get("src"):
            self.scripts.append(d["src"])

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def main():
    ap = argparse.ArgumentParser(description="解析 HTML：提取表单 action/method/inputs、链接参数名、脚本地址",
                                 epilog="示例: form_extract.py --file page.html")
    ap.add_argument("--html", default="", help="直接给 HTML 文本")
    ap.add_argument("--file", default="", help="从 HTML 文件读入")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    html = a.html
    if a.file:
        try:
            with open(a.file, encoding="utf-8", errors="replace") as f:
                html = (html + "\n" + f.read()) if html else f.read()
        except OSError as e:
            print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件: %s" % e)
            return 2
    if not html.strip():
        msg = "给 --html 或 --file 之一"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    p = FormParser()
    p.feed(html)
    params = []
    for href in p.links:
        q = urlparse(href).query
        if q:
            for k in parse_qs(q, keep_blank_values=True):
                if k not in params:
                    params.append(k)
    log = ["[表单] %d 个" % len(p.forms)]
    for i, fm in enumerate(p.forms, 1):
        names = ", ".join("%s(%s)" % (x["name"] or "?", x["type"]) for x in fm["inputs"]) or "-"
        log.append("  #%d %s %s  inputs: %s" % (i, fm["method"].upper(), fm["action"] or "(当前页)", names))
    log.append("[链接] %d 条，查询参数名: %s" % (len(p.links), ", ".join(params) or "-"))
    log.append("[脚本] %d 个: %s" % (len(p.scripts), ", ".join(p.scripts[:5]) or "-"))
    payload = {"ok": True, "form_count": len(p.forms), "forms": p.forms, "params": params,
               "link_count": len(p.links), "links": p.links[:50], "scripts": p.scripts}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())