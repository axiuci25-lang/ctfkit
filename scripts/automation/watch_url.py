#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_url.py — URL 指纹巡检（CTFkit · automation · 定时巡检，原创 stdlib）

给定 1 个或多个 URL，逐个 GET 并记录指纹：状态码 / 耗时 / 响应长度 / body SHA-256 / 页面 title / Server 头。
带 --snapshot 时：
  * 快照文件不存在 → 首次记录（first_seen=true），写入快照；
  * 快照文件已存在 → 与上次指纹逐字段对比，输出 changed 字段列表（status/sha256/title/server/length）并更新快照。
第 27 轮起 HTTP 探测/指纹/标题提取等公共逻辑抽到同目录 `_watch_common.py`（本文件仍可独立运行）。

用法示例：
    python scripts/automation/watch_url.py --url http://127.0.0.1:8899/ --snapshot E:\\watch\\snap.json
    python scripts/automation/watch_url.py --url "http://a/,http://b/" --timeout 3 --json
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402

FP_FIELDS = C.FP_FIELDS
probe = C.probe
fingerprint = C.fingerprint
split_urls = C.split_terms
validate_url = C.validate_http_url


def load_snapshot(path):
    """读快照文件；不存在返回 None；坏 JSON 抛 ValueError。"""
    if not path or not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
        raise ValueError("快照文件格式不对：需要 {\"targets\": {...}}")
    return data


def save_snapshot(path, snap):
    C.save_json_atomic(path, snap)


def check_urls(urls, timeout=5.0, method="GET", snapshot_path=None, snapshot=None):
    """探测一组 URL 并与快照对比；snapshot 可传入已加载的快照 dict（watch_run 用）。
    返回 (results, new_snapshot)。每条 result 含 first_seen / changed / changed_detail。"""
    prev_targets = (snapshot or {}).get("targets", {}) if isinstance(snapshot, dict) else {}
    new_targets = dict(prev_targets)
    results = []
    for url in urls:
        res = probe(url, timeout=timeout, method=method)
        fp = fingerprint(res)
        prev = prev_targets.get(url) or None
        first = prev is None
        changed = [] if first else [k for k in FP_FIELDS if prev.get(k) != fp.get(k)]
        detail = {k: {"old": prev.get(k), "new": fp.get(k)} for k in changed}
        res["first_seen"] = first
        res["changed"] = changed
        res["changed_detail"] = detail
        results.append(res)
        new_targets[url] = fp
    new_snap = {"version": 1, "updated": int(time.time()), "targets": new_targets}
    if snapshot_path:
        save_snapshot(snapshot_path, new_snap)
    return results, new_snap


def fmt_row(r):
    tag = "OK " if r["ok"] else ("ERR" if not r["status"] else "BAD")
    line = "[%s] %-3s %5dms %8dB sha=%s  %s" % (tag, (str(r["status"]) if r["status"] else "-"), r["ms"], r["length"],
                                                 (r["sha256"][:12] or "-"), r["url"])
    extra = []
    if r.get("title"):
        extra.append("title=%r" % r["title"][:60])
    if r.get("error"):
        extra.append("error=%s" % r["error"])
    if r.get("first_seen"):
        extra.append("首次记录")
    if r.get("changed"):
        extra.append("变更:" + ",".join(r["changed"]))
    if extra:
        line += "  [" + "; ".join(extra) + "]"
    return line


def main():
    ap = argparse.ArgumentParser(description="URL 指纹巡检：GET 记录状态码/耗时/长度/SHA-256/title/Server，可对比快照发现变更",
                                 epilog="示例: watch_url.py --url http://127.0.0.1:8899/ --snapshot snap.json")
    ap.add_argument("--url", required=True, help="一个或多个 URL（逗号/空白/换行分隔）")
    ap.add_argument("--snapshot", default="", help="快照 JSON 路径（存在→对比后更新；不存在→首次记录）")
    ap.add_argument("--method", choices=["GET", "HEAD"], default="GET")
    ap.add_argument("--timeout", type=float, default=5.0, help="单个请求超时秒数（默认 5）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()
    urls = split_urls(a.url)
    if not urls:
        msg = "--url 里没有有效 URL"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        snap = load_snapshot(a.snapshot) if a.snapshot else None
        results, _ = check_urls(urls, timeout=a.timeout, method=a.method, snapshot_path=(a.snapshot or None), snapshot=snap)
    except (ValueError, OSError) as e:
        msg = "快照读写失败: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    ok_count = sum(1 for r in results if r["ok"])
    changed_count = sum(1 for r in results if r["changed"])
    payload = {"ok": ok_count == len(results) and changed_count == 0, "total": len(results), "ok_count": ok_count,
               "changed_count": changed_count, "snapshot": a.snapshot or None, "targets": results}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        lines = [fmt_row(r) for r in results]
        lines.append("[巡检] %d/%d 正常，%d 个变更（快照: %s）" % (ok_count, len(results), changed_count, a.snapshot or "未使用"))
        print("\n".join(lines))
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())