#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""guide_export.py — 导出 VulnLab 学习模式题解为 Markdown（CTFkit · automation · 学习·题解，原创 stdlib）

从本地靶场的 /challenges 取关卡表，再逐关请求 /guide/<id>?format=json，拼成一份可离线阅读的
Markdown 题解合集（知识点 / 分步思路 / 验证命令 / 答案 / 常见坑）。
  --id <关卡id>   只导出单关
  --out <文件>    写入文件（不写则打印到 stdout 或随 --json 输出）

用法示例：
    python scripts/automation/guide_export.py --url http://127.0.0.1:8899 --out study_guides.md
    python scripts/automation/guide_export.py --url http://127.0.0.1:8899 --id sqli_union
"""
import argparse
import json
import os
import sys
import time
import urllib.parse
import urllib.request


def http_json(url, timeout=8.0):
    req = urllib.request.Request(url, headers={"User-Agent": "ctfkit-guide-export/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
    except Exception as e:
        raise RuntimeError("请求失败 %s：%s（先启动 python scripts/web/lab/vuln_lab.py）" % (url, e))
    try:
        return json.loads(raw)
    except Exception as e:
        raise RuntimeError("返回不是合法 JSON（%s）：%s" % (url, e))


def render_guide_md(g, idx=None):
    head = "## %s%s" % (("%d. " % idx) if idx else "", g.get("title", g.get("id", "?")))
    lines = [head, "",
             "- **关卡 id**：`%s` ｜ **难度**：%s ｜ **分类**：%s ｜ **入口**：`%s`" % (
                 g.get("id"), g.get("difficulty"), g.get("category"), g.get("path")),
             "- **阶段**：%s" % ("两阶段（含阶段 2 Boss 彩蛋）" if g.get("stages") == 2 else "单阶段"),
             "", "> 剧情：%s" % (g.get("story") or "—"), "",
             "### 知识点", "", g.get("knowledge") or "—", "",
             "### 分步思路", ""]
    for i, s in enumerate(g.get("steps") or [], 1):
        lines.append("%d. %s" % (i, s))
    lines += ["", "### 验证命令 / 载荷", ""]
    for cmd in (g.get("commands") or []):
        lines += ["```bash", cmd, "```"]
    lines += ["", "### 答案", ""]
    for ans in (g.get("answers") or []):
        lines.append("- `%s`" % ans)
    if g.get("stage2_hint"):
        lines += ["", "**阶段 2 提示**：%s" % g["stage2_hint"]]
    lines += ["", "### 常见坑", "", g.get("pitfalls") or "—", "", "---", ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="导出 VulnLab 学习模式题解为 Markdown（单关或合集）",
                                 epilog="示例: guide_export.py --url http://127.0.0.1:8899 --out study_guides.md")
    ap.add_argument("--url", default="http://127.0.0.1:8899", help="靶场地址（默认 http://127.0.0.1:8899）")
    ap.add_argument("--id", default="", help="只导出指定关卡 id（缺省导出全部 34 关）")
    ap.add_argument("--out", default="", help="写入 Markdown 文件（缺省打印到标准输出）")
    ap.add_argument("--json", action="store_true", help="输出 JSON 摘要")
    a = ap.parse_args()
    base = a.url.rstrip("/")

    try:
        meta = http_json(base + "/challenges")
        ch = meta.get("challenges") if isinstance(meta, dict) else None
        if not isinstance(ch, list) or not ch:
            raise RuntimeError("/challenges 没有 challenges 列表")
        ids = [c.get("id") for c in ch if isinstance(c, dict) and c.get("id")]
        if a.id:
            if a.id not in ids:
                raise RuntimeError("没有这个关卡 id: %s" % a.id)
            ids = [a.id]
        guides = []
        for gid in ids:
            g = http_json(base + "/guide/%s?format=json" % urllib.parse.quote(gid))
            if not isinstance(g, dict) or not g.get("knowledge") or not g.get("steps") or not g.get("answers"):
                raise RuntimeError("关卡 %s 的题解字段不完整（需要 knowledge/steps/commands/answers）" % gid)
            guides.append(g)
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False) if a.json else "[!] " + str(e))
        return 2

    md_parts = ["# VulnLab 学习模式题解合集", "",
                "> 导出时间：%s ｜ 来源：%s ｜ 共 %d 份题解" % (time.strftime("%Y-%m-%d %H:%M:%S"), base, len(guides)),
                "> ⚠️ 含答案剧透，建议先自己尝试再看。", ""]
    for i, g in enumerate(guides, 1):
        md_parts.append(render_guide_md(g, i))
    md = "\n".join(md_parts)

    saved = ""
    if a.out:
        try:
            parent = os.path.dirname(os.path.abspath(a.out))
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(a.out, "w", encoding="utf-8", newline="") as f:
                f.write(md)
            saved = a.out
        except Exception as e:
            print(json.dumps({"ok": False, "error": "写文件失败: %s" % e}, ensure_ascii=False) if a.json else "[!] 写文件失败: %s" % e)
            return 2

    if a.json:
        out = {"ok": True, "url": base, "total": len(guides), "ids": [g["id"] for g in guides],
               "answer_count": sum(len(g.get("answers") or []) for g in guides),
               "markdown_len": len(md)}
        if saved:
            out["saved_to"] = saved
            out["bytes"] = len(md.encode("utf-8"))
        else:
            out["markdown"] = md
        print(json.dumps(out, ensure_ascii=False))
    else:
        if saved:
            print("[+] 已导出 %d 份题解到 %s（%d 字节）" % (len(guides), saved, len(md.encode("utf-8"))))
        else:
            sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)