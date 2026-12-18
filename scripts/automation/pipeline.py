#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pipeline.py — CTFkit 一键流水线：按顺序跑多个工具并逐步汇总（CTFkit · 自动化方向原创）

--steps 用 `;` 或换行分隔，每步写 `工具id 参数...`（参数原样传给脚本，就是你在「等价命令行」里看到的那套）：
    pipeline.py --steps "crypto_encoding_tool --mode auto --input ZmxhZ3tvay99 ; ai_llm_top10_checklist --action list"
默认某一步失败（退出码非 0）就停；--keep-going 则继续跑完。

适合：把「先解码 → 再识别 → 再爆破」这种多步题串成一条命令；也方便当模板改造成自己的自动化脚本。
"""
import argparse
import json
import os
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


def split_steps(text: str):
    steps = []
    for chunk in text.replace("；", ";").replace("\n", ";").split(";"):
        chunk = chunk.strip()
        if chunk:
            steps.append(chunk)
    return steps


def main():
    ap = argparse.ArgumentParser(description="CTFkit 一键流水线：按顺序跑多个 manifest 工具并汇总每步结果",
                                 epilog="示例: pipeline.py --steps \"ai_llm_top10_checklist --action list ; prompt_injection_lab --mode suite\"")
    ap.add_argument("--steps", required=True, help="步骤：用 ; 或换行分隔，每步 `工具id 参数...`")
    ap.add_argument("--keep-going", action="store_true", help="某步失败也继续跑后面的")
    ap.add_argument("--timeout", type=float, default=120, help="每步超时秒数（默认 120）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    tools = load_manifest()
    steps = split_steps(a.steps)
    if not steps:
        print(json.dumps({"ok": False, "error": "没有解析到任何步骤"}, ensure_ascii=False) if a.json else "[!] 没有解析到任何步骤")
        return 2
    results = []
    log = []
    t0 = time.time()
    for i, st in enumerate(steps, 1):
        parts = shlex.split(st)
        tid, rest = parts[0], parts[1:]
        tool = tools.get(tid)
        if not tool or tool.get("status") != "ready" or not tool.get("entry"):
            rec = {"step": i, "text": st, "tool": tid, "exit": -2, "duration_ms": 0, "head": "未知/未就绪工具 id", "skipped": True}
            results.append(rec)
            log.append("[%d] %-24s ✘ 未找到工具 id（可用 id 见 manifest）" % (i, tid))
            if not a.keep_going:
                break
            continue
        cmd = [sys.executable, os.path.join(SCRIPTS, tool["entry"].replace("/", os.sep))] + rest
        s0 = time.time()
        try:
            p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=a.timeout)
            code, out, err = p.returncode, p.stdout, p.stderr
            head = next((l for l in out.splitlines() if l.strip()), "")[:120]
        except subprocess.TimeoutExpired:
            code, out, err, head = 124, "", "TIMEOUT", "超时被终止"
        dur = int((time.time() - s0) * 1000)
        rec = {"step": i, "text": st, "tool": tid, "exit": code, "duration_ms": dur, "head": head, "stdout": out, "stderr": err}
        results.append(rec)
        log.append("[%d] %-24s exit %-3d %5d ms  %s" % (i, tid, code, dur, head))
        if code != 0 and not a.keep_going:
            log.append("    （第 %d 步失败，停止；加 --keep-going 可跳过继续）" % i)
            break
    ok = all(r["exit"] == 0 for r in results) and len(results) == len(steps)
    total_ms = int((time.time() - t0) * 1000)
    log.append("[流水线] %d/%d 步成功，共 %d ms" % (sum(1 for r in results if r["exit"] == 0), len(steps), total_ms))
    payload = {"ok": ok, "steps": [{k: v for k, v in r.items() if k not in ("stdout", "stderr")} for r in results],
               "passed": sum(1 for r in results if r["exit"] == 0), "total": len(steps), "total_ms": total_ms}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())