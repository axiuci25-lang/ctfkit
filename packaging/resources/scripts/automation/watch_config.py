#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_config.py — 定时巡检清单管理（CTFkit · automation · 定时巡检，原创 stdlib）

维护一个 watchlist JSON（默认 ctfkit 当前目录 watchlist.json）：
  --add URL      加入/更新一个目标（--name 备注、--interval 巡检间隔分钟、--expect 期望状态码，可选）
  --remove URL   从清单删除一个目标
  --list         列出全部目标
每次只做一件事（add/remove/list 三选一）；--add 要求 http:// 或 https:// 开头，interval > 0。
清单格式：{"watchlist": [{"url": "...", "name": "...", "interval_min": 5, "expect_status": null, "added_at": 1700000000}]}

用法示例：
    python scripts/automation/watch_config.py --add http://127.0.0.1:8899/ --name 本地靶场 --interval 5
    python scripts/automation/watch_config.py --list --json
"""
import argparse
import json
import os
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402

DEFAULT_FILE = "watchlist.json"


def load_watchlist(path):
    if not os.path.exists(path):
        return {"watchlist": []}
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("watchlist"), list):
        raise ValueError("清单文件格式不对：需要 {\"watchlist\": [...]}")
    return data


def save_watchlist(path, data):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    C.save_json_atomic(path, data)


def valid_url(url):
    return C.validate_http_url(url)[0]


def main():
    ap = argparse.ArgumentParser(description="定时巡检清单管理：add / remove / list 目标（写入 watchlist.json）",
                                 epilog="示例: watch_config.py --add http://127.0.0.1:8899/ --name 本地靶场 --interval 5")
    ap.add_argument("--file", default=DEFAULT_FILE, help="清单 JSON 路径（默认 ./watchlist.json）")
    ap.add_argument("--add", default="", help="加入或更新目标 URL")
    ap.add_argument("--remove", default="", help="删除目标 URL（精确匹配）")
    ap.add_argument("--list", action="store_true", help="列出清单")
    ap.add_argument("--name", default="", help="目标备注名（--add 用）")
    ap.add_argument("--interval", default="5", help="巡检间隔分钟（--add 用，默认 5，必须 > 0）")
    ap.add_argument("--expect", default="", help="期望状态码（--add 用，可选，如 200）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg, rc=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return rc

    actions = int(bool(a.add)) + int(bool(a.remove)) + int(bool(a.list))
    if actions != 1:
        return fail("--add / --remove / --list 必须且只能选一个", 2)
    try:
        data = load_watchlist(a.file)
    except (ValueError, OSError) as e:
        return fail("读取清单失败: %s" % e, 2)
    targets = data["watchlist"]

    if a.list:
        payload = {"ok": True, "action": "list", "file": a.file, "count": len(targets), "targets": targets}
        if a.json:
            print(json.dumps(payload, ensure_ascii=False, indent=1))
        else:
            if not targets:
                print("[清单] %s：空（用 --add URL 添加目标）" % a.file)
            else:
                lines = ["[清单] %s：%d 个目标" % (a.file, len(targets))]
                for i, t in enumerate(targets, 1):
                    lines.append("  %2d. %-40s 名称=%-12s 间隔=%s 分钟 期望=%s" % (
                        i, t.get("url", ""), t.get("name") or "-", t.get("interval_min", 5),
                        t.get("expect_status") if t.get("expect_status") is not None else "-"))
                print("\n".join(lines))
        return 0

    if a.add:
        url = a.add.strip()
        if not valid_url(url):
            return fail("--add 需要一个 http:// 或 https:// 开头的合法 URL", 2)
        try:
            interval = float(a.interval)
        except Exception:
            return fail("--interval 需要是数字（分钟）", 2)
        if not (interval > 0):
            return fail("--interval 必须大于 0", 2)
        expect = None
        if str(a.expect).strip() != "":
            try:
                expect = int(str(a.expect).strip())
            except Exception:
                return fail("--expect 需要是整数状态码", 2)
            if not (100 <= expect <= 599):
                return fail("--expect 状态码应在 100–599 之间", 2)
        now = int(time.time())
        hit = next((t for t in targets if t.get("url") == url), None)
        if hit is None:
            hit = {"url": url, "name": a.name or "", "interval_min": interval, "expect_status": expect, "added_at": now}
            targets.append(hit)
            action = "added"
        else:
            if a.name:
                hit["name"] = a.name
            hit["interval_min"] = interval
            hit["expect_status"] = expect
            action = "updated"
        try:
            save_watchlist(a.file, data)
        except OSError as e:
            return fail("写清单失败: %s" % e, 2)
        payload = {"ok": True, "action": action, "file": a.file, "count": len(targets), "target": hit, "targets": targets}
        if a.json:
            print(json.dumps(payload, ensure_ascii=False, indent=1))
        else:
            print("[清单] 已%s：%s（共 %d 个）→ %s" % ("加入" if action == "added" else "更新", url, len(targets), a.file))
        return 0

    # remove
    url = a.remove.strip()
    hit = next((t for t in targets if t.get("url") == url), None)
    if hit is None:
        return fail("清单里没有这个 URL: %s" % url, 2)
    data["watchlist"] = [t for t in targets if t.get("url") != url]
    try:
        save_watchlist(a.file, data)
    except OSError as e:
        return fail("写清单失败: %s" % e, 2)
    payload = {"ok": True, "action": "removed", "file": a.file, "count": len(data["watchlist"]), "removed": hit, "targets": data["watchlist"]}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        print("[清单] 已删除：%s（剩 %d 个）" % (url, len(data["watchlist"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())