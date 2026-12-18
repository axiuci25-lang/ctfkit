#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch_files.py — 目录监听轮询：新文件一出现就自动跑指定工具（CTFkit · 自动化方向原创）

纯轮询（不依赖 watchdog）：每 --interval 秒扫一遍 --dir，发现新文件（或大小/修改时间变了）就调一个 ctfkit 工具，
打印结果首行；跑够 --duration 秒后退出并给汇总。适合「一边下题一边自动识别文件类型/抓 strings」这类场景。

用法示例：
    python scripts/automation/watch_files.py --dir ./samples --tool misc_file_magic --interval 0.5 --duration 5
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
ROOT = os.path.dirname(SCRIPTS)


def load_manifest():
    with open(os.path.join(SCRIPTS, "manifest.json"), encoding="utf-8") as f:
        return {t["id"]: t for t in json.load(f)["tools"]}


def template_for(tool):
    """看工具第一个必填/首个文本类参数：位置参数 → {file}；带 --flag 的 → --flag {file}。"""
    args = tool.get("args") or []
    pos = next((a for a in args if a.get("positional")), None)
    if pos:
        return ["{file}"]
    cand = next((a for a in args if a.get("type") in ("file", "filelist", "text") and not a.get("advanced")), None)
    if cand:
        key = cand["key"]
        flag = key if key.startswith("-") else "--" + key
        return [flag, "{file}"]
    return ["{file}"]


def snapshot(d):
    out = {}
    try:
        for name in os.listdir(d):
            p = os.path.join(d, name)
            if os.path.isfile(p):
                try:
                    st = os.stat(p)
                    out[p] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    pass
    except OSError:
        pass
    return out


def main():
    ap = argparse.ArgumentParser(description="目录监听轮询：新文件出现就自动对它跑一个 ctfkit 工具（按 --duration 秒后退出）",
                                 epilog="示例: watch_files.py --dir ./samples --tool misc_file_magic --interval 0.5 --duration 5")
    ap.add_argument("--dir", required=True, help="要监听的目录")
    ap.add_argument("--tool", default="misc_file_magic", help="新文件出现时调用的工具 id（默认 misc_file_magic）")
    ap.add_argument("--interval", type=float, default=2, help="轮询间隔秒（默认 2）")
    ap.add_argument("--duration", type=float, default=10, help="总共监听多少秒后退出（默认 10）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    tools = load_manifest()
    tool = tools.get(a.tool)
    if not tool or tool.get("status") != "ready" or not tool.get("entry"):
        msg = "未知/未就绪的工具 id: %s" % a.tool
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    if not os.path.isdir(a.dir):
        msg = "目录不存在: %s" % a.dir
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    tpl = template_for(tool)
    script = os.path.join(SCRIPTS, tool["entry"].replace("/", os.sep))
    seen = snapshot(a.dir)
    events = []
    log = []
    t_end = time.time() + max(0.1, a.duration)
    log.append("[监听] %s（工具 %s，间隔 %.1fs，共 %.1fs；已有文件 %d 个不处理）" % (a.dir, a.tool, a.interval, a.duration, len(seen)))
    while time.time() < t_end:
        time.sleep(max(0.05, min(a.interval, max(0.05, t_end - time.time()))))
        now = snapshot(a.dir)
        for p, sig in sorted(now.items()):
            if seen.get(p) == sig:
                continue
            seen[p] = sig
            cmd = [sys.executable, script] + [x.replace("{file}", p) for x in tpl]
            try:
                pr = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
                head = next((l for l in pr.stdout.splitlines() if l.strip()), "")[:100]
                ev = {"file": p, "exit": pr.returncode, "head": head, "time": round(time.time() - (t_end - a.duration), 2)}
            except subprocess.TimeoutExpired:
                ev = {"file": p, "exit": 124, "head": "超时", "time": round(time.time() - (t_end - a.duration), 2)}
            events.append(ev)
            log.append("  [新文件 %.1fs] %s → exit %d  %s" % (ev["time"], os.path.basename(p), ev["exit"], ev["head"]))
    log.append("[汇总] 共发现并处理 %d 个新文件" % len(events))
    payload = {"ok": True, "dir": a.dir, "tool": a.tool, "events": events, "count": len(events)}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())