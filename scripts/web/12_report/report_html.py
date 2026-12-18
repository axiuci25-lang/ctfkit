#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
"""
汇总成报告 —— 把一路上各个脚本的 --json 输出拼成一个 HTML
------------------------------------------------------------------
每个脚本都能 --json 出结构化结果，本脚本把它们摊平成一份可读、可存档的报告：
概览、逐份明细、原始 JSON 折在下面。单文件，不依赖网络。
"""
import argparse, html, json

CSS = """
:root{--bg:#0b0d12;--card:#141821;--line:#232936;--fg:#e6e9f0;--dim:#8b93a7;
--acc:#8b5cf6;--ok:#3ddc97;--warn:#f5b942;--bad:#ff6b6b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.7 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:26px;margin:0 0 6px;letter-spacing:.5px}
.sub{color:var(--dim);font-size:13px;margin-bottom:28px}
h2{font-size:17px;margin:34px 0 12px;padding-left:10px;border-left:3px solid var(--acc)}
h3{font-size:14px;color:var(--dim);margin:18px 0 8px;font-weight:600}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:10px 0}
table{border-collapse:collapse;width:100%;font-size:13px;margin:6px 0}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:12px}
td.k{color:var(--dim);width:180px}
code,pre{font-family:"Cascadia Code",Consolas,monospace;font-size:12.5px}
pre{background:#0a0c11;border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto;margin:8px 0}
.kv{display:flex;flex-wrap:wrap;gap:10px;margin:10px 0}
.pill{background:#1b2130;border:1px solid var(--line);border-radius:999px;
padding:4px 12px;font-size:12px}
.pill b{color:var(--acc)}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
details{margin:8px 0}
summary{cursor:pointer;color:var(--dim);font-size:13px}
.tag{display:inline-block;padding:1px 8px;border-radius:6px;font-size:11px;
background:#1f2637;color:var(--dim);margin-right:6px}
"""

def esc(x):
    return html.escape(str(x), quote=True)

def render_value(v):
    if isinstance(v, (dict, list)):
        return "<pre>%s</pre>" % esc(json.dumps(v, ensure_ascii=False, indent=2)[:4000])
    if isinstance(v, bool):
        return '<span class="%s">%s</span>' % ("ok" if v else "dim", "是" if v else "否")
    return esc(v)

def render_obj(obj):
    """把一个 JSON 对象摊成表格；列表里如果全是同构对象就摊成多行表格。"""
    out = []
    if isinstance(obj, list):
        if obj and all(isinstance(x, dict) for x in obj):
            keys, seen = [], set()
            for x in obj:
                for k in x.keys():
                    if k not in seen:
                        seen.add(k)
                        keys.append(k)
            out.append("<table><tr>%s</tr>" % "".join("<th>%s</th>" % esc(k) for k in keys))
            for row in obj[:200]:
                out.append("<tr>%s</tr>" % "".join(
                    "<td>%s</td>" % render_value(row.get(k, "")) for k in keys))
            out.append("</table>")
            if len(obj) > 200:
                out.append("<p class='sub'>只显示前 200 条，共 %d 条</p>" % len(obj))
        else:
            out.append("<pre>%s</pre>" % esc(json.dumps(obj, ensure_ascii=False, indent=2)[:6000]))
        return "".join(out)
    if not isinstance(obj, dict):
        return "<p>%s</p>" % render_value(obj)
    rows = []
    big = []
    for k, v in obj.items():
        if isinstance(v, (dict, list)) and v:
            big.append((k, v))
        else:
            rows.append("<tr><td class='k'>%s</td><td>%s</td></tr>" % (esc(k), render_value(v)))
    out.append("<table>%s</table>" % "".join(rows))
    for k, v in big:
        out.append("<h3>%s</h3>" % esc(k))
        out.append(render_obj(v))
    return "".join(out)

def main():
    ap = argparse.ArgumentParser(
        description="汇总报告：把各脚本的 --json 结果拼成一份 HTML。",
        epilog="例：python 12_report/report_html.py --title \"靶场测试\" --input a.json --input b.json --out report.html")
    ap.add_argument("--title", default="SQL 注入测试报告", help="报告标题")
    ap.add_argument("--input", action="append", required=True, help="输入文件（.json 或 .txt），可写多次")
    ap.add_argument("--label", action="append", help="对应 --input 的章节名，可选")
    ap.add_argument("--out", default="report.html", help="输出路径，默认 report.html")
    ap.add_argument("--target", help="目标地址，写在报告头部")
    a = ap.parse_args()

    labels = a.label or []
    sections, stats = [], {"files": 0, "json": 0, "text": 0}
    for i, path in enumerate(a.input):
        if not os.path.exists(path):
            warn("跳过不存在的文件：%s" % path)
            continue
        stats["files"] += 1
        name = labels[i] if i < len(labels) else os.path.basename(path)
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
        body = None
        if path.lower().endswith(".json"):
            try:
                obj = json.loads(raw)
                stats["json"] += 1
                body = render_obj(obj)
            except Exception as e:
                warn("%s 不是合法 JSON（%s），按纯文本处理" % (path, e))
        if body is None:
            stats["text"] += 1
            body = "<pre>%s</pre>" % esc(raw[:8000])
        sections.append("<h2>%s</h2>%s" % (esc(name), body))

    now = __import__("datetime").datetime.now().strftime("%Y-%m-%d %H:%M")
    head = ['<div class="wrap">', "<h1>%s</h1>" % esc(a.title),
            '<div class="sub">生成于 %s　·　%d 份材料（JSON %d / 文本 %d）%s</div>' % (
                now, stats["files"], stats["json"], stats["text"],
                ("　·　目标 " + esc(a.target)) if a.target else "")]
    doc = ("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
           "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
           "<title>%s</title><style>%s</style></head><body>%s%s</div></body></html>"
           % (esc(a.title), CSS, "".join(head), "".join(sections)))
    save_text(a.out, doc)
    info("用浏览器打开就能看，也可以直接发给队友")

if __name__ == "__main__":
    main()
