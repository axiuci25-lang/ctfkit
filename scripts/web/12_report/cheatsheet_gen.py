#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
"""
注入速查卡生成器（把原来那张死文档变成能跑的脚本）
------------------------------------------------------------------
以前 12_report/cheatsheet.html 是一份手写死的页面，改不了也没法按需裁。
现在这一步由脚本生成：按库类型和类别抽 PAYLOADS 里的条目，拼成一张
可搜索的深色速查卡，输出到指定文件（默认 cheatsheet.html）。

用法：
  python 12_report/cheatsheet_gen.py
  python 12_report/cheatsheet_gen.py --what sql --out mysql.html
  python 12_report/cheatsheet_gen.py --dbms mysql --open
"""
import argparse, html, datetime, webbrowser, urllib.parse

# 类别中文名（按键名归组）
GROUPS = [
    ("quote",      "闭合与注释"),
    ("union_cols", "联合查询模板"),
    ("version",    "看版本"),
    ("db",         "看库名"),
    ("user",       "看用户"),
    ("tables",     "列表"),
    ("columns",    "列字段"),
    ("concat",     "字符串拼接"),
    ("sleep",      "延时（时间盲注）"),
    ("sleep_alt",  "延时（备选）"),
    ("true",       "真条件"),
    ("false",      "假条件"),
    ("error",      "报错回显"),
    ("error_alt",  "报错回显（备选）"),
    ("file_read",  "读文件"),
    ("into_out",   "写文件"),
]

WHAT_GROUPS = {
    "sql":  {"quote", "union_cols", "version", "db", "user", "tables", "columns", "concat", "true", "false", "error", "error_alt"},
    "time": {"sleep", "sleep_alt", "true", "false"},
    "file": {"file_read", "into_out", "quote"},
    "all":  None,
}


def rows_for(dbms, keys):
    d = PAYLOADS.get(dbms) or {}
    out = []
    for key, label in GROUPS:
        if keys is not None and key not in keys:
            continue
        val = d.get(key)
        if val is None:
            continue
        items = val if isinstance(val, list) else [val]
        for it in items:
            out.append((label, key, str(it)))
    return out


def render(dbms, what, title):
    keys = WHAT_GROUPS.get(what)
    data = {k: rows_for(k, keys) for k in PAYLOADS}
    total = sum(len(v) for v in data.values())
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")

    def block(name, rows):
        body = []
        for label, key, val in rows:
            body.append(
                '<tr><td class="g">%s</td><td class="k"><code>%s</code></td>'
                '<td class="v" data-v="%s"><code>%s</code>'
                '<button class="cp" onclick="cp(this)">复制</button></td></tr>'
                % (html.escape(label), html.escape(key),
                   html.escape(val, quote=True), html.escape(val))
            )
        return ('<section><h2>%s<span class="n">%d</span>'
                '<input class="q" placeholder="过滤…" oninput="flt(this)"></h2>'
                '<table>%s</table></section>' % (html.escape(name), len(rows), "".join(body)))

    if dbms == "all":
        blocks = "".join('<h1 class="db">%s</h1>%s' % (html.escape(k), block(k, v))
                         for k, v in data.items() if v)
    else:
        blocks = block(dbms, data.get(dbms, []))

    return """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>%s</title>
<style>
:root{--bg:#090a0b;--panel:#0e1013;--line:#1e2228;--fg:#e6e9ef;--dim:#8b929e;--acc:#8b5cf6;--ok:#3ddc97}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.6 -apple-system,"Segoe UI",system-ui,sans-serif}
header{position:sticky;top:0;z-index:9;background:linear-gradient(180deg,#0e1013,#090a0b);border-bottom:1px solid var(--line);padding:14px 22px;display:flex;gap:14px;align-items:baseline;flex-wrap:wrap}
header h1{margin:0;font-size:17px}
header .meta{color:var(--dim);font-size:12px}
header input{margin-left:auto;background:var(--panel);border:1px solid var(--line);border-radius:8px;color:var(--fg);padding:7px 11px;width:240px;outline:none;font-size:13px}
header input:focus{border-color:var(--acc)}
main{padding:18px 22px 60px;max-width:1180px}
h1.db{font-size:14px;color:var(--acc);margin:26px 0 8px;letter-spacing:.5px;text-transform:uppercase}
section{background:var(--panel);border:1px solid var(--line);border-radius:11px;margin:0 0 12px;overflow:hidden}
section h2{margin:0;padding:10px 14px;font-size:13px;font-weight:600;border-bottom:1px solid var(--line);display:flex;gap:9px;align-items:center}
section h2 .n{color:var(--dim);font-weight:400;font-size:11.5px}
section h2 .q{margin-left:auto;background:#0a0c0e;border:1px solid var(--line);border-radius:6px;color:var(--fg);font-size:12px;padding:4px 8px;width:150px;outline:none}
table{width:100%%;border-collapse:collapse}
td{padding:7px 14px;border-top:1px solid #14171b;vertical-align:top}
tr:first-child td{border-top:0}
td.g{color:var(--dim);font-size:12px;white-space:nowrap;width:130px}
td.k code{color:#a78bfa;font-size:12px}
td.v{position:relative}
td.v code{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;color:#cfd6e4;word-break:break-all}
.cp{float:right;opacity:0;margin-left:12px;background:#1a1f26;border:1px solid var(--line);color:var(--dim);border-radius:6px;font-size:11px;padding:2px 7px;cursor:pointer}
td.v:hover .cp{opacity:1}
.cp:hover{color:var(--ok);border-color:#2c4a3c}
mark{background:rgba(139,92,246,.45);color:#fff;border-radius:3px}
footer{color:var(--dim);font-size:12px;padding:0 22px 30px}
</style></head><body>
<header><h1>%s</h1><span class="meta">%d 条 · 生成于 %s</span>
<input placeholder="全表过滤，比如 union / sleep" oninput="fltAll(this)"></header>
<main>%s</main>
<footer>这份文件由 <code>12_report/cheatsheet_gen.py</code> 生成，源数据在 <code>sqli_common.py</code> 的 PAYLOADS。改 payload 请改那里再重跑脚本。</footer>
<script>
function cp(b){var t=b.parentNode.querySelector("code").innerText;navigator.clipboard.writeText(t);b.textContent="已复制";setTimeout(function(){b.textContent="复制"},900);}
function flt(inp){var q=inp.value.toLowerCase(),sec=inp.closest("section");sec.querySelectorAll("tbody tr, tr").forEach(function(r){if(r.querySelector("td.g"))r.style.display=r.innerText.toLowerCase().indexOf(q)>=0?"":"none";});}
function fltAll(inp){var q=inp.value.toLowerCase();document.querySelectorAll("td.v").forEach(function(td){var tr=td.parentNode;tr.style.display=tr.innerText.toLowerCase().indexOf(q)>=0?"":"none";});}
</script></body></html>""" % (html.escape(title), html.escape(title), total, now, blocks)


def main():
    ap = argparse.ArgumentParser(description="生成注入速查卡 HTML（原来的死文档改成能跑的脚本）")
    ap.add_argument("--dbms", default="all", choices=["all"] + list(PAYLOADS), help="只生成某个库的卡片，默认全部")
    ap.add_argument("--what", default="all", choices=list(WHAT_GROUPS), help="只保留某类 payload：sql/time/file/all")
    ap.add_argument("--out", default="cheatsheet.html", help="输出文件，默认 cheatsheet.html")
    ap.add_argument("--title", default="注入速查卡", help="页面标题")
    ap.add_argument("--open", action="store_true", help="生成后直接用浏览器打开")
    a = ap.parse_args()

    out = a.out
    if not os.path.isabs(out):
        out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), out)
    html_txt = render(a.dbms, a.what, a.title)
    with open(out, "w", encoding="utf-8") as f:
        f.write(html_txt)
    ok("已生成 %s（%d 字节）" % (out, len(html_txt.encode("utf-8"))))
    if a.open:
        webbrowser.open("file://" + urllib.parse.quote(out))
        info("已尝试在默认浏览器打开")


if __name__ == "__main__":
    main()
