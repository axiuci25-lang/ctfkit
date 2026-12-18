#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_diff.py — 响应体文本 diff（CTFkit · automation · 定时巡检，原创 stdlib）

抓取 URL 当前响应体，与 --store 里上次保存的响应体做 unified diff：
  * --store 不存在 → 首次记录（first=true），写入响应体，退出 0（ok=true）；
  * 内容完全一致 → changed=false 退出 0（ok=true）；
  * 内容有变化 → 输出 diff_preview（前 --max-lines 行，含 +/- 与上下文）、added_lines / removed_lines / diff_lines_total，
    把响应体更新进 --store，退出 1（ok=false）；
  * 请求失败（无响应）→ 不覆盖旧 store，ok=false 退出 1；store 读写失败 → {"ok": false, "error": ...} 退出 2。
第 27 轮起 HTTP 抓取用公共模块 `_watch_common.py`。

用法示例：
    python scripts/automation/watch_diff.py --url http://127.0.0.1:8899/ --store lab_body.txt
    python scripts/automation/watch_diff.py --url http://127.0.0.1:8899/vuln/get --store body.txt --max-lines 20 --json
"""
import argparse
import difflib
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402


def fetch_text(url, timeout=5.0):
    """返回 (status, text, error, ms)。"""
    status, body, headers, err, ms = C.fetch(url, timeout=timeout)
    return status, (body.decode("utf-8", errors="ignore") if body else ""), err, ms


def diff_texts(old, new, max_lines=60):
    """纯函数：返回 (changed, diff_lines_total, preview, added, removed)。"""
    if old == new:
        return False, 0, [], 0, 0
    diff = list(difflib.unified_diff(old.splitlines(), new.splitlines(), fromfile="prev", tofile="now", lineterm="", n=1))
    added = sum(1 for x in diff if x.startswith("+") and not x.startswith("+++"))
    removed = sum(1 for x in diff if x.startswith("-") and not x.startswith("---"))
    return True, len(diff), diff[:max(0, max_lines)], added, removed


def main():
    ap = argparse.ArgumentParser(description="响应体文本 diff：抓 URL 当前响应体，与 --store 上次文件做 unified diff，并更新 store",
                                 epilog="示例: watch_diff.py --url http://127.0.0.1:8899/ --store lab_body.txt")
    ap.add_argument("--url", required=True, help="要抓取的 URL")
    ap.add_argument("--store", default="watch_body.txt", help="上次响应体保存路径（默认 watch_body.txt）")
    ap.add_argument("--max-lines", default="60", help="diff_preview 最多输出多少行（默认 60）")
    ap.add_argument("--timeout", type=float, default=5.0, help="请求超时秒数（默认 5）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg, rc=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return rc

    try:
        max_lines = int(float(a.max_lines))
        if max_lines < 0:
            raise ValueError()
    except Exception:
        return fail("--max-lines 需要是非负整数")
    try:
        old = open(a.store, "r", encoding="utf-8", errors="ignore").read() if os.path.isfile(a.store) else None
    except OSError as e:
        return fail("读取 store 失败: %s" % e)
    status, text, err, ms = fetch_text(a.url, timeout=a.timeout)
    if status == 0:
        payload = {"ok": False, "url": a.url, "status": 0, "error": err or "无响应", "first": False,
                   "changed": False, "added_lines": 0, "removed_lines": 0, "diff_lines_total": 0, "diff_preview": [],
                   "store": a.store, "ms": ms}
        if a.json:
            print(json.dumps(payload, ensure_ascii=False, indent=1))
        else:
            print("[!] 请求失败，未更新 store：%s（%s）" % (a.url, payload["error"]))
        return 1
    first = old is None
    if first:
        changed, total, preview, added, removed = False, 0, [], 0, 0
    else:
        changed, total, preview, added, removed = diff_texts(old, text, max_lines)
    if first or changed or not os.path.isfile(a.store):
        try:
            parent = os.path.dirname(os.path.abspath(a.store))
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(a.store, "w", encoding="utf-8", newline="") as f:
                f.write(text)
        except OSError as e:
            return fail("写 store 失败: %s" % e)
    prev_hash = hashlib.sha256(old.encode("utf-8", errors="ignore")).hexdigest() if old is not None else ""
    new_hash = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
    ok = not changed
    payload = {"ok": ok, "url": a.url, "status": status, "ms": ms, "first": first, "changed": changed,
               "identical": not changed and not first, "added_lines": added, "removed_lines": removed,
               "diff_lines_total": total, "diff_preview": preview, "sha256_prev": prev_hash, "sha256_new": new_hash,
               "store": a.store}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        if first:
            print("[首次] %s 响应体已保存到 %s（%d 字符）" % (a.url, a.store, len(text)))
        elif not changed:
            print("[一致] %s 响应体与上次相同（sha256 %s）" % (a.url, new_hash[:12]))
        else:
            print("[变更] %s 响应体有变化：+%d / -%d 行（diff 共 %d 行，显示前 %d 行）→ %s" % (
                a.url, added, removed, total, len(preview), a.store))
            for ln in preview:
                print("  " + ln)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())