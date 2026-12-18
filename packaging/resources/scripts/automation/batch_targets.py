#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""batch_targets.py — 批量目标执行器：同一工具对一串目标逐个跑并汇总（CTFkit · 自动化方向原创）

  --tool      manifest 里的工具 id（如 flag_hunt）
  --targets   目标列表：每行一个（URL / 域名 / 文件路径），# 开头为注释
  --args      参数模板（如 "--url {target} --timeout 5"）；不给时把 target 作为位置参数传（适合 reverse 这类文件工具）
  --timeout   单个目标超时秒数（默认 60）

每个目标单独起子进程，互不影响；输出汇总表（exit / 耗时 / 首行），--json 给机器读。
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


def main():
    ap = argparse.ArgumentParser(description="批量目标执行器：同一个工具对多个目标逐个跑，汇总每行结果",
                                 epilog="示例: batch_targets.py --tool flag_hunt --targets \"http://127.0.0.1:8899/vuln/get?id=1\" --args \"--url {target}\"")
    ap.add_argument("--tool", required=True, help="manifest 工具 id")
    ap.add_argument("--targets", required=True, help="每行一个目标（# 开头为注释）")
    ap.add_argument("--args", default="", help="参数模板（{target} 占位）；留空则把 target 当位置参数")
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    tools = load_manifest()
    tool = tools.get(a.tool)
    if not tool or tool.get("status") != "ready" or not tool.get("entry"):
        msg = "未知/未就绪的工具 id: %s" % a.tool
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    targets = []
    for line in a.targets.replace("；", "\n").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            targets.append(line)
    if not targets:
        print(json.dumps({"ok": False, "error": "没有有效目标"}, ensure_ascii=False) if a.json else "[!] 没有有效目标")
        return 2
    template = shlex.split(a.args) if a.args.strip() else None
    script = os.path.join(SCRIPTS, tool["entry"].replace("/", os.sep))
    rows = []
    log = []
    t0 = time.time()
    for tgt in targets:
        if template is None:
            cmd = [sys.executable, script, tgt]
        else:
            cmd = [sys.executable, script] + [p.replace("{target}", tgt) for p in template]
        s0 = time.time()
        try:
            p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=a.timeout)
            code, out, err = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            code, out, err = 124, "", "TIMEOUT"
        dur = int((time.time() - s0) * 1000)
        head = next((l for l in out.splitlines() if l.strip()), (err.splitlines() or [""])[0])[:100]
        rows.append({"target": tgt, "exit": code, "duration_ms": dur, "head": head})
        log.append("[%-22s] exit %-3d %5d ms  %s" % (tgt[:22], code, dur, head))
    ok_n = sum(1 for r in rows if r["exit"] == 0)
    log.append("[汇总] %d/%d 成功，共 %d ms（工具 %s）" % (ok_n, len(rows), int((time.time() - t0) * 1000), a.tool))
    payload = {"ok": ok_n == len(rows), "tool": a.tool, "total": len(rows), "ok_count": ok_n, "rows": rows}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0 if ok_n == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())