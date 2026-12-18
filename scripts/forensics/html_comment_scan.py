#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""html_comment_scan.py — 网页取证：HTML 注释 / 隐藏 input / display:none 元素 / meta 标签 / flag 特征（CTFkit · 取证原创 · 第 20 轮）

网页题最常见的藏东西位置：`<!-- 注释 -->`、`<input type="hidden">` 的值、`style="display:none"` / `font-size:0` 的元素、
meta generator/author/description、以及被 CSS 藏起来的文本。逐项抽取并标出含 flag{ / ctf{ 特征的片段。

用法示例：
    python scripts/forensics/html_comment_scan.py --file page.html
    python scripts/forensics/html_comment_scan.py --file page.html --grep secret --json
"""
import argparse
import json
import os
import re
import sys

FLAG_RE = re.compile(r"(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}<>\r\n]{1,120}\}", re.I)
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
INPUT_RE = re.compile(r"<input\b[^>]*>", re.I)
ATTR_RE = re.compile(r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
HIDDEN_STYLE_RE = re.compile(r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|%)?\b|opacity\s*:\s*0\b|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b)", re.I)
TAG_RE = re.compile(r"<([a-zA-Z0-9]+)([^>]*)>", re.S)
META_RE = re.compile(r"<meta\b[^>]*>", re.I)


def attrs_of(s: str):
    out = {}
    for m in ATTR_RE.finditer(s):
        out[m.group(1).lower()] = next(g for g in m.group(2, 3, 4) if g is not None)
    return out


def scan_html(html: str, grep: str = ""):
    comments = [c.strip()[:400] for c in COMMENT_RE.findall(html)]
    hidden_inputs = []
    for m in INPUT_RE.finditer(html):
        at = attrs_of(m.group(0))
        if at.get("type", "").lower() == "hidden":
            hidden_inputs.append({"name": at.get("name", ""), "value": at.get("value", "")})
    hidden_blocks = []
    for m in TAG_RE.finditer(html):
        at = attrs_of(m.group(2))
        st = at.get("style", "")
        if st and HIDDEN_STYLE_RE.search(st):
            if at.get("type", "").lower() == "hidden":
                continue
            hidden_blocks.append({"tag": m.group(1).lower(), "id": at.get("id", ""), "class": at.get("class", ""), "style": st[:120]})
    metas = []
    for m in META_RE.finditer(html):
        at = attrs_of(m.group(0))
        if at.get("name") or at.get("property"):
            metas.append({"name": at.get("name") or at.get("property"), "content": at.get("content", "")[:200]})
    grep_hits = []
    if grep:
        g = grep.lower()
        for m in re.finditer(re.escape(g), html, re.I):
            s = max(0, m.start() - 40); e = min(len(html), m.end() + 40)
            grep_hits.append(html[s:e].replace("\n", " "))
    flags = sorted(set(FLAG_RE.findall(html)))
    return {"comments": comments, "hidden_inputs": hidden_inputs, "hidden_blocks": hidden_blocks, "metas": metas,
            "grep_hits": grep_hits[:50], "flags": flags}


def main():
    ap = argparse.ArgumentParser(description="HTML 取证：注释 / 隐藏 input / display:none / meta / flag 特征扫描",
                                 epilog="示例: html_comment_scan.py --file page.html --grep secret --json")
    ap.add_argument("--file", required=True, help="HTML 文件")
    ap.add_argument("--grep", default="", help="可选：额外关键词（不区分大小写，带上下文输出）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        with open(a.file, "rb") as f:
            html = f.read().decode("utf-8", "replace")
        r = scan_html(html, a.grep)
    except Exception as e:
        return fail("解析失败: %s" % e)
    log = ["[HTML 取证] 注释 %d 条 · 隐藏 input %d 个 · 隐藏样式元素 %d 个 · meta %d 条 · flag 特征 %d 个" % (
        len(r["comments"]), len(r["hidden_inputs"]), len(r["hidden_blocks"]), len(r["metas"]), len(r["flags"]))]
    for c in r["comments"][:20]:
        log.append("  <!-- %s -->" % c[:120].replace("\n", " "))
    for h in r["hidden_inputs"][:20]:
        log.append("  <input hidden> %s = %s" % (h["name"], h["value"]))
    for h in r["hidden_blocks"][:20]:
        log.append("  隐藏元素 <%s> id=%s class=%s style=%s" % (h["tag"], h["id"] or "-", h["class"] or "-", h["style"]))
    for m in r["metas"]:
        log.append("  meta[%s] = %s" % (m["name"], m["content"]))
    if r["flags"]:
        log.append("  [!] flag 特征: %s" % ", ".join(r["flags"]))
    for g in r["grep_hits"][:20]:
        log.append("  grep: …%s…" % g)
    payload = {"ok": True}
    payload.update(r)
    payload["counts"] = {k: len(r[k]) for k in ("comments", "hidden_inputs", "hidden_blocks", "metas", "grep_hits", "flags")}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())