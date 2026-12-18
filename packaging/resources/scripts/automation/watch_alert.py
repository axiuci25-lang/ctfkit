#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_alert.py — 关键词 / 状态码告警巡检（CTFkit · automation · 定时巡检，原创 stdlib）

对一个 URL 做一次告警判定：
  * 状态码：必须等于 --expect-status（默认 200），否则 alert kind=status；没拿到 HTTP 响应 → kind=network；
  * 关键词：--keywords 逗号/换行分隔，大小写不敏感，记录命中次数与首处上下文（正则可 --regex，命中给 match 文本）；
  * 无 alerts → ok=true 退出 0；有 alerts → ok=false 退出 1；参数/正则非法 → {"ok": false, "error": ...} 退出 2。
第 27 轮起 HTTP 探测/分词用公共模块 `_watch_common.py`。

用法示例：
    python scripts/automation/watch_alert.py --url http://127.0.0.1:8899/ --keywords "flag,admin" --expect-status 200
    python scripts/automation/watch_alert.py --url http://127.0.0.1/target --regex "flag\\{[^}]+\\}" --json
"""
import argparse
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402


def context_of(text, idx, span, width=30):
    lo = max(0, idx - width)
    hi = min(len(text), idx + span + width)
    return re.sub(r"\s+", " ", text[lo:hi]).strip()[:120]


def evaluate(url, status, text, err, expect_status, keywords, regex):
    """纯函数：根据探测结果生成 alerts 列表（便于测试/复用）。"""
    alerts = []
    if status == 0:
        alerts.append({"kind": "network", "detail": err or "无响应", "url": url})
        return alerts
    if status != expect_status:
        alerts.append({"kind": "status", "expected": expect_status, "actual": status,
                       "detail": "状态码 %d != 期望 %d" % (status, expect_status), "url": url})
    low = text.lower()
    for kw in keywords:
        k = kw.lower()
        cnt = low.count(k)
        if cnt > 0:
            pos = low.find(k)
            alerts.append({"kind": "keyword", "pattern": kw, "count": cnt,
                           "contexts": [context_of(text, pos, len(kw))], "url": url})
    for rx in regex:
        try:
            ms = list(rx.finditer(text))
        except re.error:
            continue
        if ms:
            alerts.append({"kind": "regex", "pattern": rx.pattern, "count": len(ms),
                           "matches": [m.group(0)[:80] for m in ms[:5]],
                           "contexts": [context_of(text, ms[0].start(), max(1, ms[0].end() - ms[0].start()))], "url": url})
    return alerts


def main():
    ap = argparse.ArgumentParser(description="关键词 / 状态码告警巡检：GET 一个 URL，检查状态码是否等于期望值、页面是否命中关键词/正则",
                                 epilog="示例: watch_alert.py --url http://127.0.0.1:8899/ --keywords \"flag,admin\" --expect-status 200")
    ap.add_argument("--url", required=True, help="要巡检的 URL")
    ap.add_argument("--keywords", default="", help="关键词（逗号/换行分隔，大小写不敏感）")
    ap.add_argument("--regex", default="", help="正则（可选；命中即告警）")
    ap.add_argument("--expect-status", default="200", help="期望状态码（默认 200）")
    ap.add_argument("--timeout", type=float, default=5.0, help="请求超时秒数（默认 5）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    try:
        expect = int(str(a.expect_status).strip())
        if not (100 <= expect <= 599):
            raise ValueError()
    except Exception:
        return fail("--expect-status 需要是 100–599 的整数状态码")
    regex = []
    if a.regex.strip():
        try:
            regex = [re.compile(a.regex)]
        except re.error as e:
            return fail("--regex 不是合法正则: %s" % e)
    keywords = C.split_terms(a.keywords)
    status, body, headers, err, ms = C.fetch(a.url, timeout=a.timeout)
    text = body.decode("utf-8", errors="ignore") if body else ""
    alerts = evaluate(a.url, status, text, err, expect, keywords, regex)
    ok = len(alerts) == 0
    payload = {"ok": ok, "url": a.url, "status": status, "expect_status": expect, "ms": ms,
               "length": len(text.encode("utf-8", errors="ignore")),
               "sha256": hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest() if text else "",
               "checked_keywords": keywords, "checked_regex": [r.pattern for r in regex],
               "alert_count": len(alerts), "alerts": alerts}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        lines = ["[告警巡检] %s → 状态 %s（期望 %d），关键词 %d 个，正则 %d 个，告警 %d 条" % (
            a.url, (str(status) if status else "-"), expect, len(keywords), len(regex), len(alerts))]
        for al in alerts:
            if al["kind"] == "status":
                lines.append("  [告警·状态码] 实际 %s != 期望 %s" % (al["actual"], al["expected"]))
            elif al["kind"] == "network":
                lines.append("  [告警·无响应] %s" % al["detail"])
            elif al["kind"] == "keyword":
                lines.append("  [告警·关键词] %r ×%d 上下文: %s" % (al["pattern"], al["count"], al["contexts"][0]))
            else:
                lines.append("  [告警·正则] %r ×%d 命中: %s" % (al["pattern"], al["count"], ", ".join(al["matches"])[:100]))
        if ok:
            lines.append("[通过] 无告警")
        print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())