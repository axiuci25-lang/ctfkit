#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pipeline_parallel.py — 并发流水线：几步互不依赖的步骤同时跑（CTFkit · automation 方向原创）

pipeline.py 是串行；当几步之间没有依赖（比如同时跑几个互不相关的检查）时用这个：
按 --workers 开线程池并发起子进程，结果仍按步骤顺序汇总。

用法示例：
    python scripts/automation/pipeline_parallel.py --steps "ai_llm_top10_checklist --action list ; ai_prompt_injection_lab --mode suite" --workers 2
"""
import argparse
import concurrent.futures
import json
import os
import re
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
ROOT = os.path.dirname(SCRIPTS)


def load_manifest():
    with open(os.path.join(SCRIPTS, "manifest.json"), encoding="utf-8") as f:
        return {t["id"]: t for t in json.load(f)["tools"]}


def split_steps(text):
    return [s.strip() for s in re.split(r"[;\n；]", text) if s.strip()]


def main():
    ap = argparse.ArgumentParser(description="并发跑多个互不依赖的步骤（线程池 + 子进程），按步骤顺序汇总 exit/耗时/首行",
                                 epilog="示例: pipeline_parallel.py --steps \"ai_llm_top10_checklist --action list ; ai_prompt_injection_lab --mode suite\" --workers 2")
    ap.add_argument("--steps", required=True, help="步骤：用 ; 或换行分隔，每步 `工具id 参数...`")
    ap.add_argument("--workers", type=int, default=4, help="并发数（默认 4）")
    ap.add_argument("--timeout", type=float, default=120, help="每步超时秒数（默认 120）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    steps = split_steps(a.steps)
    if not steps:
        print(json.dumps({"ok": False, "error": "没有解析到任何步骤"}, ensure_ascii=False) if a.json else "[!] 没有解析到任何步骤")
        return 2
    tools = load_manifest()
    # 第 33 轮（monkey 修 bug）：步骤带未闭合引号时 shlex.split 抛 ValueError 会 Traceback → 提前校验给友好 JSON + rc2
    parsed = []
    for idx, st in enumerate(steps, 1):
        try:
            parts = shlex.split(st)
        except ValueError as e:
            msg = "步骤 %d 引号不匹配，无法解析：%s" % (idx, e)
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
            return 2
        if not parts:
            msg = "步骤 %d 为空" % idx
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
            return 2
        parsed.append((idx, parts))

    def run_one(idx_parts):
        idx, parts = idx_parts
        tid, rest = parts[0], parts[1:]
        tool = tools.get(tid)
        if not tool or tool.get("status") != "ready" or not tool.get("entry"):
            return {"step": idx, "tool": tid, "exit": -2, "duration_ms": 0, "head": "未知/未就绪工具 id"}
        cmd = [sys.executable, os.path.join(SCRIPTS, tool["entry"].replace("/", os.sep))] + rest
        s0 = time.time()
        try:
            p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=a.timeout)
            code, out = p.returncode, p.stdout
            head = next((l for l in out.splitlines() if l.strip()), "")[:120]
        except subprocess.TimeoutExpired:
            code, head = 124, "超时被终止"
        return {"step": idx, "tool": tid, "exit": code, "duration_ms": int((time.time() - s0) * 1000), "head": head}

    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.workers)) as pool:
        results = list(pool.map(run_one, parsed))
    results.sort(key=lambda r: r["step"])
    total_ms = int((time.time() - t0) * 1000)
    passed = sum(1 for r in results if r["exit"] == 0)
    ok = passed == len(steps)
    log = ["[%d] %-24s exit %-3d %5d ms  %s" % (r["step"], r["tool"], r["exit"], r["duration_ms"], r["head"]) for r in results]
    log.append("[并发流水线] %d/%d 步成功，共 %d ms（workers=%d）" % (passed, len(steps), total_ms, a.workers))
    payload = {"ok": ok, "passed": passed, "total": len(steps), "total_ms": total_ms, "workers": a.workers, "steps": results}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())