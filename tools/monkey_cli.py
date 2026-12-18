#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""monkey_cli.py — 猴子测试（CLI 侧）：对 manifest 里所有非联网工具随机乱传参数，找「崩溃 / 非 JSON 输出 / 超时」三类 bug（第 24 轮自驱质量工具）

对每个工具（跳过 network=true 的 61 个联网工具）跑若干轮：
  A. noargs      只给 --json（不给必填参数）→ 期望 argparse 报错退出 2，且 stderr 不能有 Traceback
  B. junk-required 每个必填参数塞随机垃圾值（按类型：text/textarea 空串·"0"·"-1"·"zzz"·"{}"·"[]"·"0x"·超长串·emoji·路径穿越；file 不存在的路径；number "0"/"-1"/"1e999"/"abc"；select 合法选项）用 --key=VALUE 形式传，避免值以 - 开头被 argparse 当选项
  C. junk-all     必填 + 随机 2 个可选参数同样塞垃圾（check 参数随机开/关）
判定违例（violation）：
  - traceback：stdout/stderr 出现 Python Traceback（脚本没兜住的异常）
  - timeout：超过 --timeout 秒
  - bad-json：给了 --json，stdout 非空但不是合法 JSON（例：先 print 了一行日志再输出 JSON）
  - bad-fail-json：退出码非 0 且 stdout 非空，但不是 {"ok": false, ...} 形状
  - bad-exit：退出码不在 {0, 1, 2}（如 Windows 访问违例 0xC0000005）
输出：违规明细 + 各退出码统计；有违例时退出码 1。结果另存 build/monkey_report.json。

用法示例：
    python tools/monkey_cli.py                 # 全量
    python tools/monkey_cli.py --only bc_ --seed 7 --verbose
"""
import argparse
import json
import re
import os
import random
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
MAN = os.path.join(SCRIPTS, "manifest.json")
NOPE_FILE = os.path.join(ROOT, "tools", "__monkey_no_such_file__.bin")
NOPE_DIR = os.path.join(ROOT, "tools", "__monkey_no_such_dir__")
NOPE_DIR2 = os.path.join(ROOT, "tools")
TEXT_JUNK = ["", "0", "-1", "zzz", "{}", "[]", "0x", "a" * 300, "🙈🐒emoji", "../etc/passwd", "--help", "' OR 1=1 --", "%00%2e%2e"]
NUM_JUNK = ["0", "-1", "999999999999999999999999", "abc", "1.5", "1e999"]
# 真·Python 未捕获异常头：`Traceback (most recent call last):`。
# 注意不能只搜裸词 "Traceback"——strings_scan / misc_strings_entropy 扫 README.md（里面写了 bug 说明「无 Traceback」）时会把该词当普通字符串打印出来，曾造成 3 条假阳性（第 24 轮 verify 里踩到）。
TRACEBACK_RE = re.compile(r"Traceback \(most recent call last\):")


def junk_value(a, rnd):
    t = a["type"]
    if t in ("text", "textarea"):
        return rnd.choice(TEXT_JUNK)
    if t == "number":
        return rnd.choice(NUM_JUNK)
    if t == "file":
        return rnd.choice([NOPE_FILE, NOPE_DIR, NOPE_DIR2, os.path.join(ROOT, "README.md")])
    if t == "select":
        opts = a.get("options") or []
        return rnd.choice(opts)["value"] if opts else ""
    return None


def has_json_arg(tool):
    # 只有「json 布尔开关」才算 --json 模式；patch_diff 之类把 json 当输出文件路径（text）的不算
    return any(x["key"] == "json" and x["type"] == "check" for x in tool["args"])


def build_args(tool, required, rnd, opt_count):
    """按 manifest 的 arg 声明构造乱传参数：只有声明了 json 参数才传 --json；positional=true 的参数放最前（老脚本 sys.argv[1] 认位置参数）。"""
    args = ["--json"] if has_json_arg(tool) else []
    positional_vals = []
    for a in tool["args"]:
        if a["key"] == "json":
            continue
        is_req = a.get("required")
        if required == "req" and not is_req:
            continue
        t = a["type"]
        if t == "check":
            if required == "all" and rnd.random() < 0.5:
                args.append("--%s" % a["key"])
            continue
        if required == "all" and not is_req:
            if opt_count <= 0:
                continue
            opt_count -= 1
        v = junk_value(a, rnd)
        if v is None:
            continue
        if a.get("positional"):
            positional_vals.append(v)
        else:
            args.append("--%s=%s" % (a["key"], v))
    return positional_vals + args


def main():
    ap = argparse.ArgumentParser(description="猴子测试（CLI）：对 manifest 非联网工具随机乱传参数，找崩溃/非 JSON/超时")
    ap.add_argument("--only", default="", help="只测 id 含该子串的工具")
    ap.add_argument("--seed", type=int, default=20261217)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--report", default=os.path.join(ROOT, "build", "monkey_report.json"))
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    m = json.load(open(MAN, encoding="utf-8"))
    # auto_win_* 是桌面 RPA（弹窗/等窗口会阻塞），不在 CLI 猴子范围内
    tools = [t for t in m["tools"] if not t.get("network") and not t["id"].startswith("auto_win_") and (not a.only or a.only in t["id"])]
    violations, rc_stats, total = [], {}, 0
    sandbox = tempfile.mkdtemp(prefix="ctfkit-monkey-")  # 在沙箱目录里跑，猴子乱传 --out 也不会把垃圾写进仓库
    t0 = time.time()
    for ti, t in enumerate(tools):
        entry = os.path.join(SCRIPTS, t["entry"])
        if not os.path.isfile(entry):
            violations.append({"tool": t["id"], "round": "-", "kind": "missing-entry", "detail": t["entry"]})
            continue
        jjson = has_json_arg(t)
        noargs_args = ["--json"] if jjson else []
        rounds = [("noargs", noargs_args), ("junk-required", build_args(t, "req", rnd, 0)), ("junk-all", build_args(t, "all", rnd, 2))]
        for rname, args in rounds:
            total += 1
            cmd = [sys.executable, entry] + args
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=a.timeout, cwd=sandbox)
                rc, out, err = p.returncode, p.stdout, p.stderr
            except subprocess.TimeoutExpired:
                violations.append({"tool": t["id"], "round": rname, "kind": "timeout", "detail": " ".join(args)[:160]})
                continue
            rc_stats[str(rc)] = rc_stats.get(str(rc), 0) + 1
            if TRACEBACK_RE.search(out) or TRACEBACK_RE.search(err):
                last = (err or out).strip().splitlines()[-1][:200]
                violations.append({"tool": t["id"], "round": rname, "kind": "traceback", "detail": last, "args": " ".join(args)[:160]})
            if rc not in (0, 1, 2):
                violations.append({"tool": t["id"], "round": rname, "kind": "bad-exit", "detail": str(rc), "args": " ".join(args)[:160]})
            if jjson and out.strip():
                try:
                    j = json.loads(out)
                except Exception as e:
                    violations.append({"tool": t["id"], "round": rname, "kind": "bad-json", "detail": str(e)[:120] + " | " + out.strip()[:100], "args": " ".join(args)[:160]})
                    j = None
                if j is not None and rc != 0 and not (isinstance(j, dict) and j.get("ok") is False):
                    violations.append({"tool": t["id"], "round": rname, "kind": "bad-fail-json", "detail": out.strip()[:120], "args": " ".join(args)[:160]})
            if a.verbose and ti % 20 == 0:
                print(".. %d/%d %s" % (ti + 1, len(tools), t["id"]))
    dt = time.time() - t0
    by_kind = {}
    for v in violations:
        by_kind.setdefault(v["kind"], []).append(v)
    print("\n[monkey] tools=%d runs=%d in %.1fs  rc_stats=%s" % (len(tools), total, dt, rc_stats))
    for k, vs in sorted(by_kind.items()):
        print("  [%s] × %d" % (k, len(vs)))
        for v in vs[:30]:
            print("    - %s (%s): %s" % (v["tool"], v["round"], v["detail"]))
    report = {"tools": len(tools), "runs": total, "elapsed_s": round(dt, 1), "rc_stats": rc_stats, "by_kind": {k: len(v) for k, v in by_kind.items()}, "violations": violations}
    try:
        os.makedirs(os.path.dirname(a.report), exist_ok=True)
        with open(a.report, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
    except OSError:
        pass
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())