#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_compare.py — 多份巡检报告对比（CTFkit · automation · 定时巡检，原创 stdlib）

对比两份巡检数据（--before 旧 / --after 新），自动识别两种输入格式：
  * watch_report.py --json 的输出（含 targets 数组：url / availability_pct / total / changed_count / latest）；
  * watch_history.jsonl 历史事件（按 URL 聚合成同样形状）；
输出每个 URL 的变化：可用率差值、检查次数差值、变更次数差值、最近状态是否变化；
并归类：新增目标 new_targets / 消失目标 removed_targets / 退化 regressions（可用率下降或最近失败）/ 改善 improvements；
文件缺失或不是可识别格式 → {"ok": false, "error": ...} 退出 2；正常对比 ok=true 退出 0。

用法示例：
    python scripts/automation/watch_compare.py --before report_w1.json --after report_w2.json
    python scripts/automation/watch_compare.py --before old_history.jsonl --after new_history.jsonl --json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _watch_common as C  # noqa: E402


def normalize(data):
    """把 report JSON dict 或 history 事件列表归一成 {url: {name, availability_pct, total, ok_count, changed_count, latest_status, latest_ok}}。"""
    out = {}
    if isinstance(data, dict) and isinstance(data.get("targets"), list):
        for t in data["targets"]:
            if not isinstance(t, dict) or not t.get("url"):
                continue
            latest = t.get("latest") or {}
            out[t["url"]] = {"name": t.get("name") or "", "availability_pct": float(t.get("availability_pct") or 0.0),
                             "total": int(t.get("total") or 0), "ok_count": int(t.get("ok_count") or 0),
                             "changed_count": int(t.get("changed_count") or 0),
                             "latest_status": latest.get("status") or 0, "latest_ok": bool(latest.get("ok"))}
        return out
    if isinstance(data, list):
        for ev in data:
            if not isinstance(ev, dict) or not ev.get("url"):
                continue
            t = out.setdefault(ev["url"], {"name": "", "availability_pct": 0.0, "total": 0, "ok_count": 0,
                                           "changed_count": 0, "latest_status": 0, "latest_ok": False})
            if ev.get("name"):
                t["name"] = ev["name"]
            t["total"] += 1
            if ev.get("ok"):
                t["ok_count"] += 1
            if ev.get("changed"):
                t["changed_count"] += 1
            t["latest_status"] = ev.get("status") or 0
            t["latest_ok"] = bool(ev.get("ok"))
        for t in out.values():
            t["availability_pct"] = round(100.0 * t["ok_count"] / t["total"], 1) if t["total"] else 0.0
        return out
    raise ValueError("无法识别的格式：需要 watch_report --json 输出（含 targets）或 history 事件数组")


def load_any(path):
    if not os.path.exists(path):
        raise ValueError("文件不存在: %s" % path)
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()
    try:
        return normalize(json.loads(text))
    except ValueError:
        pass
    except Exception:
        pass
    # 第 27 轮：JSONL 回退走公共 load_history（坏行自动跳过）
    ev_path = path
    if os.path.isfile(ev_path):
        events, _skipped = C.load_history(ev_path)
        if events:
            return normalize(events)
    raise ValueError("文件既不是 report JSON 也不是 history JSONL: %s" % path)


def compare(before, after):
    """纯函数：返回对比结果 dict。"""
    rows, new_t, removed_t, regressions, improvements = [], [], [], [], []
    for url in sorted(set(before) | set(after)):
        b, a = before.get(url), after.get(url)
        if b is None:
            new_t.append(url)
            rows.append({"url": url, "status": "new", "after": a})
            continue
        if a is None:
            removed_t.append(url)
            rows.append({"url": url, "status": "removed", "before": b})
            continue
        d_av = round(a["availability_pct"] - b["availability_pct"], 1)
        status_changed = b["latest_status"] != a["latest_status"] or b["latest_ok"] != a["latest_ok"]
        trend = "same"
        if d_av < 0 or (b["latest_ok"] and not a["latest_ok"]):
            trend = "regressed"
            regressions.append(url)
        elif d_av > 0 or (not b["latest_ok"] and a["latest_ok"]):
            trend = "improved"
            improvements.append(url)
        rows.append({"url": url, "name": a.get("name") or b.get("name") or "", "status": "compared", "trend": trend,
                     "availability_before": b["availability_pct"], "availability_after": a["availability_pct"],
                     "availability_delta": d_av, "total_before": b["total"], "total_after": a["total"],
                     "total_delta": a["total"] - b["total"], "changed_before": b["changed_count"],
                     "changed_after": a["changed_count"], "changed_delta": a["changed_count"] - b["changed_count"],
                     "status_before": b["latest_status"], "status_after": a["latest_status"],
                     "status_changed": status_changed, "latest_ok_before": b["latest_ok"], "latest_ok_after": a["latest_ok"]})
    return {"ok": True, "urls": len(rows), "new_targets": new_t, "removed_targets": removed_t,
            "regressions": regressions, "improvements": improvements, "compared": rows}


def main():
    ap = argparse.ArgumentParser(description="多份巡检报告对比：对比新旧两份 report JSON 或 history JSONL，输出可用率/状态/变更差值并标出退化与改善",
                                 epilog="示例: watch_compare.py --before report_w1.json --after report_w2.json")
    ap.add_argument("--before", required=True, help="旧报告（report JSON 或 history JSONL）")
    ap.add_argument("--after", required=True, help="新报告（report JSON 或 history JSONL）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    try:
        before = load_any(a.before)
        after = load_any(a.after)
    except (ValueError, OSError) as e:
        return fail("读取失败: %s" % e)
    result = compare(before, after)
    result["before"] = a.before
    result["after"] = a.after
    if a.json:
        print(json.dumps(result, ensure_ascii=False, indent=1))
    else:
        lines = ["[报告对比] %s → %s：%d 个目标，退化 %d，改善 %d，新增 %d，消失 %d" % (
            a.before, a.after, result["urls"], len(result["regressions"]), len(result["improvements"]),
            len(result["new_targets"]), len(result["removed_targets"]))]
        for r in result["compared"]:
            if r["status"] == "new":
                lines.append("  [新增] %s" % r["url"])
            elif r["status"] == "removed":
                lines.append("  [消失] %s" % r["url"])
            else:
                lines.append("  [%s] %-36s 可用率 %s%% → %s%% (%+.1f)  状态 %s → %s  变更 %d → %d" % (
                    {"same": "不变", "regressed": "退化", "improved": "改善"}[r["trend"]], r["url"],
                    r["availability_before"], r["availability_after"], r["availability_delta"],
                    r["status_before"] or "-", r["status_after"] or "-", r["changed_before"], r["changed_after"]))
        print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())