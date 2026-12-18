#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""study_progress.py — 学习进度打卡（CTFkit · automation · 学习·题解，原创 stdlib）

本地记录 VulnLab 哪几关已经做完（默认 study_progress.json）：
  --done id1,id2    标记完成（幂等：已完成的保持首次完成时间）
  --undone id1,id2  取消完成
  --reset           清空全部进度
  默认（不带动作）   查看进度清单与完成百分比
可配 --total N 或 --plan study_plan.json（study_plan.py --json 的输出）计算百分比；
加 --sync 会把当前完成清单 POST 到靶场 /api/progress（进度同步到靶场网页 /progress）。

用法示例：
    python scripts/automation/study_progress.py --done robots,headers
    python scripts/automation/study_progress.py --plan study_plan.json --json
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.request

ID_RE = re.compile(r"^[a-z0-9_]{2,32}$")


def load_progress(path):
    if not os.path.exists(path):
        return {"done": {}}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        raise ValueError("进度文件不是合法 JSON: %s" % e)
    if not isinstance(data, dict) or not isinstance(data.get("done"), dict):
        raise ValueError("进度文件格式不对：需要 {\"done\": {\"id\": {\"at\": 时间戳}}}")
    return data


def save_progress(path, data):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def parse_ids(s):
    ids = []
    for part in (s or "").replace("，", ",").split(","):
        p = part.strip()
        if not p:
            continue
        if not ID_RE.match(p):
            raise ValueError("非法关卡 id: %r（只允许小写字母/数字/下划线，2~32 位）" % p)
        if p not in ids:
            ids.append(p)
    return ids


def plan_total(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
    except Exception as e:
        raise ValueError("读不了学习计划文件: %s" % e)
    if isinstance(obj, dict) and isinstance(obj.get("plan"), list):
        return len(obj["plan"]), {x.get("id") for x in obj["plan"] if isinstance(x, dict) and x.get("id")}
    if isinstance(obj, dict) and isinstance(obj.get("challenges"), list):
        return len(obj["challenges"]), {x.get("id") for x in obj["challenges"] if isinstance(x, dict) and x.get("id")}
    raise ValueError("计划文件看不到 plan/challenges 列表")


def main():
    ap = argparse.ArgumentParser(description="VulnLab 学习进度打卡（本地 JSON，不联网）",
                                 epilog="示例: study_progress.py --done robots,headers --total 34")
    ap.add_argument("--file", default="study_progress.json", help="进度 JSON 路径（默认 ./study_progress.json）")
    ap.add_argument("--done", default="", help="完成关卡 id（逗号分隔）")
    ap.add_argument("--undone", default="", help="取消完成关卡 id（逗号分隔）")
    ap.add_argument("--reset", action="store_true", help="清空全部进度")
    ap.add_argument("--plan", default="", help="study_plan.py --json 输出文件（用于总关卡数与百分比）")
    ap.add_argument("--total", default="0", help="总关卡数（缺省 0 = 不算百分比；--plan 优先）")
    ap.add_argument("--sync", action="store_true", help="把当前完成清单同步到靶场 /api/progress（需 --url 可达）")
    ap.add_argument("--url", default="http://127.0.0.1:8899", help="靶场地址（--sync 用，默认 http://127.0.0.1:8899）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    try:
        total, known = 0, set()
        if a.plan:
            total, known = plan_total(a.plan)
        elif a.total not in ("", "0"):
            try:
                total = int(a.total)
            except Exception:
                return fail("--total 必须是正整数")
            if total < 0:
                return fail("--total 不能为负")
        data = load_progress(a.file)
        done = data["done"]
        action = "status"
        newly, already, removed = [], [], []

        if a.reset:
            action = "reset"
            removed = sorted(done)
            done.clear()
        elif a.done:
            action = "done"
            ids = parse_ids(a.done)
            if known:
                unknown = [i for i in ids if i not in known]
                if unknown:
                    return fail("这些 id 不在学习计划里: %s" % ",".join(unknown))
            for i in ids:
                if i in done:
                    already.append(i)
                else:
                    done[i] = {"at": int(time.time())}
                    newly.append(i)
        elif a.undone:
            action = "undone"
            for i in parse_ids(a.undone):
                if i in done:
                    done.pop(i, None)
                    removed.append(i)

        if action != "status":
            try:
                save_progress(a.file, data)
            except Exception as e:
                return fail("写进度文件失败: %s" % e)
        ids_all = sorted(done)
        count = len(ids_all)
        percent = None
        if total > 0:
            percent = round(min(100.0, 100.0 * count / total), 1)
        synced, srv_prog = False, None
        if a.sync:
            body = json.dumps({"done": ids_all}, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(a.url.rstrip("/") + "/api/progress", data=body,
                                         headers={"Content-Type": "application/json"}, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=8) as r:
                    srv_prog = json.loads(r.read().decode("utf-8", "replace"))
                synced = bool(isinstance(srv_prog, dict) and srv_prog.get("ok"))
            except Exception as e:
                return fail("同步进度到靶场失败: %s（先启动 python scripts/web/lab/vuln_lab.py）" % e)
        if a.json:
            print(json.dumps({"ok": True, "action": action, "file": a.file, "count": count, "total": total,
                              "percent": percent, "done": ids_all, "newly_done": newly, "already_done": already,
                              "removed": removed, "reset": bool(a.reset),
                              "outside_plan": [i for i in ids_all if known and i not in known],
                              "synced": synced, "server_progress": srv_prog}, ensure_ascii=False))
        else:
            if action == "done":
                print("[+] 打卡完成：新增 %s；已打过 %s" % (newly or "无", already or "无"))
            elif action == "undone":
                print("[+] 已取消：%s" % (removed or "无"))
            elif action == "reset":
                print("[+] 已清空进度（原 %d 条）" % len(removed))
            pct = (" · 完成 %.1f%%（%d/%d）" % (percent, count, total)) if percent is not None else ""
            print("学习进度：%d 关%s" % (count, pct))
            if ids_all:
                print("已完成：" + ", ".join(ids_all))
            else:
                print("还没有打卡记录，用 --done <id> 标记第一关吧。")
            if synced:
                print("[+] 已同步进度到靶场 %s（服务端 %s/%s 关）" % (a.url.rstrip("/"), srv_prog.get("count"), srv_prog.get("total")))
        return 0
    except ValueError as e:
        return fail(str(e))
    except Exception as e:
        return fail("出错: %s" % e)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)