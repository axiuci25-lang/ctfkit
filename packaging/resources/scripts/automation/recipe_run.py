#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recipe_run.py — 跑一个「一键做题」recipe 配方（CTFkit · automation 方向原创 · 第 13 轮）

读取 recipes/<名字>.json（或直接给 .json 路径），把 --vars "file=xxx; url=yyy" 的变量替换进每步的 {占位符}，
然后像 pipeline 一样按顺序跑 manifest 里的工具（子进程 + cwd=项目根 + 单步超时）。
跑之前先检查必需变量：缺了就直接报错（列出缺哪个、举个例子），不会半路才失败。

用法示例：
    python scripts/automation/recipe_run.py --recipe misc_file_triage --vars "file=samples/chal.bin"
    python scripts/automation/recipe_run.py --recipe web_site_headers --vars "url=http://127.0.0.1:8899/"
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
DEFAULT_DIR = os.path.join(ROOT, "recipes")
PH = re.compile(r"\{([A-Za-z0-9_\-]+)\}")


def load_manifest():
    with open(os.path.join(SCRIPTS, "manifest.json"), encoding="utf-8") as f:
        return {t["id"]: t for t in json.load(f)["tools"]}


def split_vars(text):
    out = {}
    for part in (text or "").replace("；", ";").split(";"):
        for sub in part.splitlines():
            sub = sub.strip()
            if not sub:
                continue
            if "=" not in sub:
                continue
            k, v = sub.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def split_step(step):
    """posix=False：保留 Windows 路径里的反斜杠；去掉成对引号。"""
    toks = shlex.split(step, posix=False)
    out = []
    for t in toks:
        if len(t) >= 2 and t[0] == t[-1] and t[0] in ("'", '"'):
            t = t[1:-1]
        out.append(t)
    return out


def quote_val(v):
    return '"%s"' % v if any(ch.isspace() for ch in v) else v


def resolve_recipe(name, rdir):
    if name.endswith(".json") or os.sep in name or "/" in name:
        return name if os.path.isfile(name) else None
    p = os.path.join(rdir, name if name.endswith(".json") else name + ".json")
    return p if os.path.isfile(p) else None


def main():
    ap = argparse.ArgumentParser(description="跑一个一键做题 recipe：变量替换 {占位符} 后按序执行 manifest 工具步骤",
                                 epilog="示例: recipe_run.py --recipe misc_file_triage --vars \"file=samples/chal.bin\"")
    ap.add_argument("--recipe", required=True, help="配方名（recipes/<name>.json）或 .json 路径")
    ap.add_argument("--vars", default="", help="变量：k=v，多个用 ; 分隔（如 \"file=a.bin; url=http://...\"）")
    ap.add_argument("--dir", default=DEFAULT_DIR, help="配方目录（默认 ctfkit/recipes）")
    ap.add_argument("--timeout", type=float, default=120, help="每步超时秒数（默认 120）")
    ap.add_argument("--keep-going", action="store_true", help="某步失败也继续跑后面的步骤")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    rp = resolve_recipe(a.recipe, a.dir)
    if not rp:
        msg = "找不到配方: %s（用 recipe_list 看有哪些）" % a.recipe
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        with open(rp, encoding="utf-8") as f:
            rec = json.load(f)
    except Exception as e:
        msg = "配方不是合法 JSON: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    steps = rec.get("steps") or []
    if not isinstance(steps, list) or not steps:
        msg = "配方没有 steps"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    var_defs = [v for v in (rec.get("vars") or []) if isinstance(v, dict) and v.get("name")]
    provided = split_vars(a.vars)
    wanted = [v["name"] for v in var_defs]
    for st in steps:
        for m in PH.finditer(str(st)):
            if m.group(1) not in wanted:
                wanted.append(m.group(1))
    missing = [k for k in wanted if k not in provided or provided[k] == ""]
    if missing:
        hints = "; ".join("%s=%s" % (v["name"], v.get("example", "...")) for v in var_defs if v.get("name") in missing)
        msg = "缺少变量: %s（示例: --vars \"%s\"）" % (", ".join(missing), hints or "; ".join(m + "=..." for m in missing))
        print(json.dumps({"ok": False, "error": msg, "missing": missing}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    def fill(s):
        def rep(m):
            return quote_val(provided.get(m.group(1), m.group(0)))
        return PH.sub(rep, str(s))

    tools = load_manifest()
    results, log = [], []
    t0 = time.time()
    for i, raw in enumerate(steps, 1):
        step = fill(raw)
        parts = split_step(step)
        tid, rest = (parts[0], parts[1:]) if parts else ("", [])
        tool = tools.get(tid)
        if not tool or tool.get("status") != "ready" or not tool.get("entry"):
            rec2 = {"step": i, "tool": tid, "exit": -2, "duration_ms": 0, "head": "未知/未就绪工具 id"}
            results.append(rec2)
            log.append("[%d] %-24s ✘ 未找到工具 id: %r" % (i, tid, step[:80]))
            if not a.keep_going:
                break
            continue
        cmd = [sys.executable, os.path.join(SCRIPTS, tool["entry"].replace("/", os.sep))] + rest
        s0 = time.time()
        try:
            p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=a.timeout)
            code, out = p.returncode, p.stdout
            head = next((l for l in out.splitlines() if l.strip()), "")[:120]
        except subprocess.TimeoutExpired:
            code, head = 124, "超时被终止"
        dur = int((time.time() - s0) * 1000)
        results.append({"step": i, "tool": tid, "exit": code, "duration_ms": dur, "head": head})
        log.append("[%d] %-24s exit %-3d %5d ms  %s" % (i, tid, code, dur, head))
        if code != 0 and not a.keep_going:
            log.append("    （第 %d 步失败，停止；--keep-going 可继续）" % i)
            break
    ok = len(results) == len(steps) and all(r["exit"] == 0 for r in results)
    total_ms = int((time.time() - t0) * 1000)
    log.append("[配方 %s] %s，%d/%d 步成功，共 %d ms%s" % (
        rec.get("name", a.recipe), rec.get("title", ""), sum(1 for r in results if r["exit"] == 0), len(steps), total_ms,
        ("；提示: " + str(rec.get("notes"))) if rec.get("notes") else ""))
    payload = {"ok": ok, "recipe": rec.get("name", a.recipe), "title": rec.get("title", ""), "category": rec.get("category", ""),
               "passed": sum(1 for r in results if r["exit"] == 0), "total": len(steps), "total_ms": total_ms,
               "steps": results, "notes": rec.get("notes", "")}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())