#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""study_quiz.py — 学习抽认卡 / 小测（CTFkit · automation · 学习·题解，原创 stdlib）

从本地靶场 /challenges 抽 N 关做抽认卡：
  --mode story（默认）：给剧情，猜是哪一关（答案含标题/id/入口/分类）
  --mode hint         ：给直白提示，猜是哪一关
  --count N           ：抽几张（1~关卡总数，默认 5）
  --seed 42           ：固定随机种子，同种子同题目同顺序（方便自测/复现）
不包含答案 flag（只考「题面 ↔ 关卡」对应与知识面）。

用法示例：
    python scripts/automation/study_quiz.py --count 5 --seed 42
    python scripts/automation/study_quiz.py --json --mode hint --count 3
"""
import argparse
import json
import random
import sys
import urllib.request


def fetch_challenges(url, timeout=8.0):
    u = url.rstrip("/") + "/challenges"
    req = urllib.request.Request(u, headers={"User-Agent": "ctfkit-study-quiz/1.0"})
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
        raise RuntimeError("/challenges 没有 challenges 列表")
    return [c for c in ch if isinstance(c, dict) and c.get("id")]


def make_cards(challenges, count, seed, mode):
    # 按 id 排序保证同种子结果完全可复现（与 JSON 原始顺序无关）
    pool = sorted(challenges, key=lambda c: c.get("id", ""))
    rng = random.Random(seed if seed not in ("", None) else None)
    picked = rng.sample(pool, min(count, len(pool)))
    cards = []
    for i, c in enumerate(picked, 1):
        q = c.get("story", "") if mode == "story" else c.get("hint", "")
        if not q:
            q = c.get("hint") or c.get("story") or c.get("title", "")
        cards.append({
            "no": i, "question": q, "mode": mode,
            "answer_id": c.get("id"), "answer_title": c.get("title"),
            "answer_path": c.get("path"), "category": c.get("category"),
            "difficulty": c.get("difficulty"),
        })
    return cards


def main():
    ap = argparse.ArgumentParser(description="VulnLab 学习抽认卡：给剧情/提示猜关卡（确定性随机，可复现）",
                                 epilog="示例: study_quiz.py --count 5 --seed 42 --mode story")
    ap.add_argument("--url", default="http://127.0.0.1:8899", help="靶场地址（默认 http://127.0.0.1:8899）")
    ap.add_argument("--count", default="5", help="抽题数量（1~总关卡数，默认 5）")
    ap.add_argument("--seed", default="", help="随机种子（缺省每次随机；固定后同种子同顺序）")
    ap.add_argument("--mode", default="story", help="出题模式：story（剧情，默认）/ hint（直白提示）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    mode = (a.mode or "").strip().lower()
    if mode not in ("story", "hint"):
        return fail("--mode 只能是 story 或 hint")
    try:
        count = int(a.count)
    except Exception:
        return fail("--count 必须是整数")
    if count < 1:
        return fail("--count 必须 >= 1")
    try:
        ch = fetch_challenges(a.url)
        if count > len(ch):
            return fail("--count 最多 %d（靶场共 %d 关）" % (len(ch), len(ch)))
        cards = make_cards(ch, count, a.seed, mode)
    except Exception as e:
        return fail(str(e))

    if a.json:
        print(json.dumps({"ok": True, "url": a.url.rstrip("/"), "mode": mode, "count": len(cards),
                          "seed": a.seed, "total_challenges": len(ch), "cards": cards}, ensure_ascii=False))
    else:
        print("[*] 学习抽认卡 · 模式=%s · 共 %d 题（同 --seed 可复现）\n" % (mode, len(cards)))
        for c in cards:
            print("── 第 %d 题 ──" % c["no"])
            print("题面：%s" % c["question"])
            print("思考一下这关考什么、入口长什么样……")
            print("答案：%s（%s）｜ 入口 %s ｜ %s / %s\n" % (c["answer_title"], c["answer_id"], c["answer_path"], c["category"], c["difficulty"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)