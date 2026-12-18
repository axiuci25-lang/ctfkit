#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pipeline_resume.py — 可断点续跑的流水线（CTFkit · automation 方向原创）

和 pipeline.py 一样按顺序跑多个 manifest 工具，但每步成功后把进度写进状态文件（默认 runs/pipeline_state.json）：
中途某步失败/被打断后，再跑同一条命令会跳过已完成的步骤，从失败那步继续；全部完成后自动清掉状态文件。
`--reset` 清空进度从头跑。

用法示例：
    python scripts/automation/pipeline_resume.py --steps "ai_llm_top10_checklist --action list ; ai_prompt_injection_lab --mode suite"
"""
import argparse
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
DEFAULT_STATE = os.path.join(ROOT, "runs", "pipeline_state.json")


def load_manifest():
    with open(os.path.join(SCRIPTS, "manifest.json"), encoding="utf-8") as f:
        return {t["id"]: t for t in json.load(f)["tools"]}


def split_steps(text):
    return [s.strip() for s in re.split(r"[;\n；]", text) if s.strip()]


def read_state(path, steps):
    try:
        with open(path, encoding="utf-8") as f:
            st = json.load(f)
        if st.get("steps") == steps and isinstance(st.get("done"), list) and len(st["done"]) == len(steps):
            return st
    except Exception:
        pass
    return {"steps": steps, "done": [False] * len(steps)}


def write_state(path, state):
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=1)
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser(description="可断点续跑的流水线：成功后记进度，再跑时跳过已完成步骤，全部完成后清状态文件",
                                 epilog="示例: pipeline_resume.py --steps \"ai_llm_top10_checklist --action list ; ai_prompt_injection_lab --mode suite\"")
    ap.add_argument("--steps", required=True, help="步骤：用 ; 或换行分隔，每步 `工具id 参数...`")
    ap.add_argument("--state", default=DEFAULT_STATE, help="断点状态文件（默认 runs/pipeline_state.json）")
    ap.add_argument("--reset", action="store_true", help="清掉已有进度，从头跑")
    ap.add_argument("--timeout", type=float, default=120, help="每步超时秒数（默认 120）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    steps = split_steps(a.steps)
    if not steps:
        print(json.dumps({"ok": False, "error": "没有解析到任何步骤"}, ensure_ascii=False) if a.json else "[!] 没有解析到任何步骤")
        return 2
    if a.reset and os.path.exists(a.state):
        try:
            os.remove(a.state)
        except OSError:
            pass
    tools = load_manifest()
    state = read_state(a.state, steps)
    results, log = [], []
    t0 = time.time()
    for i, st in enumerate(steps, 1):
        if state["done"][i - 1]:
            rec = {"step": i, "text": st, "tool": shlex.split(st)[0], "exit": 0, "duration_ms": 0,
                   "head": "（上次已完成，跳过）", "skipped": True}
            results.append(rec)
            log.append("[%d] %-24s 跳过（已完成）" % (i, rec["tool"]))
            continue
        parts = shlex.split(st)
        tid, rest = parts[0], parts[1:]
        tool = tools.get(tid)
        if not tool or tool.get("status") != "ready" or not tool.get("entry"):
            rec = {"step": i, "text": st, "tool": tid, "exit": -2, "duration_ms": 0, "head": "未知/未就绪工具 id", "skipped": False}
            results.append(rec)
            log.append("[%d] %-24s ✘ 未找到工具 id（进度已保存，可改完命令再续跑）" % (i, tid))
            break
        cmd = [sys.executable, os.path.join(SCRIPTS, tool["entry"].replace("/", os.sep))] + rest
        s0 = time.time()
        try:
            p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=a.timeout)
            code, out = p.returncode, p.stdout
            head = next((l for l in out.splitlines() if l.strip()), "")[:120]
        except subprocess.TimeoutExpired:
            code, head = 124, "超时被终止"
        dur = int((time.time() - s0) * 1000)
        rec = {"step": i, "text": st, "tool": tid, "exit": code, "duration_ms": dur, "head": head, "skipped": False}
        results.append(rec)
        log.append("[%d] %-24s exit %-3d %5d ms  %s" % (i, tid, code, dur, head))
        if code == 0:
            state["done"][i - 1] = True
            write_state(a.state, state)
        else:
            log.append("    （第 %d 步失败，进度已保存；重跑同一命令会从这一步继续，--reset 可从头来）" % i)
            break
    ok = len(results) == len(steps) and all(r["exit"] == 0 for r in results)
    if ok:
        try:
            if os.path.exists(a.state):
                os.remove(a.state)
        except OSError:
            pass
    total_ms = int((time.time() - t0) * 1000)
    executed = sum(1 for r in results if not r["skipped"])
    log.append("[流水线] %d/%d 步成功（本次实际执行 %d 步，跳过 %d 步），共 %d ms" % (
        sum(1 for r in results if r["exit"] == 0), len(steps), executed, len(results) - executed, total_ms))
    payload = {"ok": ok, "completed": ok, "step_count": len(steps), "executed": executed,
               "passed": sum(1 for r in results if r["exit"] == 0), "total": len(steps),
               "total_ms": total_ms, "state": a.state,
               "steps": [{k: v for k, v in r.items() if k != "text"} for r in results]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())