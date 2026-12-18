#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""study_plan.py — 新手学习计划生成器（CTFkit · automation · 学习·题解，原创 stdlib）

从本地靶场（VulnLab）的 /challenges 拉取 34 关元数据，按难度（入门 → 简单 → 进阶）排成
新手学习计划：Markdown 勾选清单 / JSON 结构化计划。

用法示例：
    python scripts/automation/study_plan.py --url http://127.0.0.1:8899
    python scripts/automation/study_plan.py --url http://127.0.0.1:8899 --out study_plan.md
    python scripts/automation/study_plan.py --json > study_plan.json
"""
import argparse
import json
import os
import sys
import urllib.request

DIFF_ORDER = ["入门", "简单", "进阶"]


def fetch_challenges(url, timeout=8.0):
    u = url.rstrip("/") + "/challenges"
    req = urllib.request.Request(u, headers={"User-Agent": "ctfkit-study-plan/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
    except Exception as e:
        raise RuntimeError("连不上靶场 %s：%s（先启动 python scripts/web/lab/vuln_lab.py）" % (u, e))
    try:
        obj = json.loads(raw)
    except Exception as e:
        raise RuntimeError("靶场返回不是合法 JSON：%s" % e)
    ch = obj.get("challenges") if isinstance(obj, dict) else None
    if not isinstance(ch, list) or not ch:
        raise RuntimeError("靶场 /challenges 没有 challenges 列表")
    for c in ch:
        if not isinstance(c, dict) or not c.get("id") or not c.get("title"):
            raise RuntimeError("关卡元数据缺 id/title")
    return obj, ch


def build_plan(challenges):
    rank = {d: i for i, d in enumerate(DIFF_ORDER)}
    indexed = list(enumerate(challenges))
    indexed.sort(key=lambda it: (rank.get(it[1].get("difficulty"), 9), it[0]))
    plan = []
    for n, (_, c) in enumerate(indexed, 1):
        plan.append({
            "order": n, "id": c.get("id"), "title": c.get("title"),
            "category": c.get("category"), "difficulty": c.get("difficulty"),
            "path": c.get("path"), "story": c.get("story", ""), "hint": c.get("hint", ""),
            "stages": c.get("stages", 1), "guide": c.get("guide", "/guide/%s" % c.get("id")),
        })
    return plan


def build_markdown(plan, url):
    lines = ["# CTFkit · VulnLab 新手学习计划", "",
             "> 来源：%s/challenges ｜ 共 %d 关 ｜ 顺序：入门 → 简单 → 进阶 ｜ 做一关勾一格" % (url.rstrip("/"), len(plan)),
             "", "> 卡住时可看学习模式题解：`%s/guide`，或运行 `python scripts/web/lab/vuln_lab.py --guide`。" % url.rstrip("/"), ""]
    cur = None
    for p in plan:
        if p["difficulty"] != cur:
            cur = p["difficulty"]
            lines.append("## %s（%d 关）" % (cur, sum(1 for x in plan if x["difficulty"] == cur)))
            lines.append("")
        stage = " · 两阶段" if p.get("stages") == 2 else ""
        lines.append("- [ ] **%02d. %s**（`%s`）· %s%s" % (p["order"], p["title"], p["id"], p["category"], stage))
        lines.append("  - 入口：`%s` ｜ 题解：`%s`" % (p["path"], p["guide"]))
        lines.append("  - 剧情：%s" % (p["story"] or "—"))
        lines.append("  - 提示：%s" % (p["hint"] or "—"))
    lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="生成 VulnLab 新手学习计划（按难度排序，Markdown/JSON）",
                                 epilog="示例: study_plan.py --url http://127.0.0.1:8899 --out study_plan.md")
    ap.add_argument("--url", default="http://127.0.0.1:8899", help="靶场地址（默认 http://127.0.0.1:8899）")
    ap.add_argument("--out", default="", help="把 Markdown 学习计划写到文件")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    try:
        meta, ch = fetch_challenges(a.url)
        plan = build_plan(ch)
        by_diff = {}
        for d in DIFF_ORDER:
            n = sum(1 for x in plan if x["difficulty"] == d)
            if n:
                by_diff[d] = n
        md = build_markdown(plan, a.url)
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
                out = {"ok": False, "error": "写文件失败: %s" % e}
                print(json.dumps(out, ensure_ascii=False) if a.json else "[!] " + out["error"])
                return 2
    except Exception as e:
        out = {"ok": False, "error": str(e)}
        print(json.dumps(out, ensure_ascii=False) if a.json else "[!] " + str(e))
        return 2

    if a.json:
        out = {"ok": True, "url": a.url, "total": len(plan), "by_difficulty": by_diff,
               "stages2": sum(1 for x in plan if x.get("stages") == 2), "plan": plan}
        if saved:
            out["saved_to"] = saved
            out["bytes"] = len(md.encode("utf-8"))
        print(json.dumps(out, ensure_ascii=False))
    else:
        if saved:
            print("[+] 已写入学习计划：%s（%d 关：%s）" % (saved, len(plan), " / ".join("%s %d" % kv for kv in by_diff.items())))
        else:
            print(md)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)