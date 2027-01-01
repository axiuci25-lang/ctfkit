#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ghidra_headless.py — Ghidra analyzeHeadless 自动探测与反编译编排（beta3）。

行为：
  1. 按 --ghidra-home / GHIDRA_HOME / GHIDRA_INSTALL_DIR / PATH / 常见安装目录 查找 analyzeHeadless(.bat)
  2. 未安装：不报错退出，返回 available=false + 精确安装提示与可复制命令模板（exit 0）
  3. 已安装：调用 analyzeHeadless 导入目标 → 运行自带 DumpDecomp.java → 读取
     decompiled.c / functions.txt / summary.json，提取函数数、flag 与反编译节选
只分析本地文件，不联网、不执行被分析目标。默认 --timeout 120 秒（Ghidra 分析可能较慢）。
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from revdeep_common import emit, error_out, find_flags, read_file, tail_text, uniq_keep  # noqa: E402

SCRIPT_DIR = os.path.join(HERE, "ghidra_scripts")
SCRIPT_NAME = "DumpDecomp.java"


def _headless_in(home):
    """在给定 Ghidra 根目录下寻找 analyzeHeadless 可执行文件。"""
    if not home:
        return ""
    cands = [
        os.path.join(home, "support", "analyzeHeadless.bat"),
        os.path.join(home, "support", "analyzeHeadless"),
        os.path.join(home, "support", "analyzeHeadless.cmd"),
        os.path.join(home, "analyzeHeadless.bat"),
        os.path.join(home, "analyzeHeadless"),
    ]
    for c in cands:
        if os.path.isfile(c):
            return c
    return ""


def _common_homes():
    homes = []
    if os.name == "nt":
        roots = [r"C:\ghidra", r"C:\tools", r"C:\Program Files", os.path.expanduser("~")]
        for r in roots:
            try:
                for d in sorted(glob.glob(os.path.join(r, "ghidra*")))[:8]:
                    if os.path.isdir(d):
                        homes.append(d)
            except OSError:
                pass
    else:
        for pat in ("/opt/ghidra*", "/usr/local/ghidra*", os.path.expanduser("~/ghidra*")):
            for d in sorted(glob.glob(pat))[:8]:
                if os.path.isdir(d):
                    homes.append(d)
    return homes


def detect_ghidra(explicit=""):
    """返回 (headless_path, home, searched)。"""
    searched = []
    if explicit:
        searched.append("--ghidra-home=" + explicit)
        hit = _headless_in(explicit)
        if hit:
            return hit, explicit, searched
    for env_name in ("GHIDRA_HOME", "GHIDRA_INSTALL_DIR"):
        h = os.environ.get(env_name, "").strip()
        if h:
            searched.append("%s=%s" % (env_name, h))
            hit = _headless_in(h)
            if hit:
                return hit, h, searched
    for exe in ("analyzeHeadless", "analyzeHeadless.bat", "analyzeHeadless.cmd"):
        w = shutil.which(exe)
        if w:
            searched.append("PATH:" + exe)
            return w, os.path.dirname(os.path.dirname(w)), searched
    searched.append("PATH")
    for h in _common_homes():
        searched.append(h)
        hit = _headless_in(h)
        if hit:
            return hit, h, searched
    return "", "", searched


def _build_command(headless, project_dir, project_name, target, timeout):
    # Windows .bat/.cmd 必须经 cmd /c；其余直接 exec
    if os.name == "nt" and headless.lower().endswith((".bat", ".cmd")):
        base = ["cmd", "/c", headless]
    else:
        base = [headless]
    cmd = base + [
        project_dir, project_name,
        "-import", target,
        "-scriptPath", SCRIPT_DIR,
        "-postScript", SCRIPT_NAME,
        "-analysisTimeoutPerFile", str(max(30, int(timeout))),
        "-max-cpu", "2",
        "-deleteProject",
    ]
    return cmd


def _fmt_cmd(cmd):
    return " ".join(('"%s"' % c if (" " in c or "\\" in c and os.name == "nt" and not c.startswith("/")) else c) for c in cmd)


def main():
    ap = argparse.ArgumentParser(description="Ghidra analyzeHeadless 自动探测 + 反编译导出（反编译 C / 函数清单 / flag）")
    ap.add_argument("--file", required=True, help="待分析的 ELF/PE/Mach-O 等文件")
    ap.add_argument("--ghidra-home", default="", help="Ghidra 安装根目录（默认自动探测 GHIDRA_HOME / PATH / 常见目录）")
    ap.add_argument("--out", default="", help="输出目录（默认临时目录）；写出 decompiled.c/functions.txt/summary.json")
    ap.add_argument("--timeout", type=int, default=120, help="Ghidra 分析超时秒数（默认 120，至少 30）")
    ap.add_argument("--max-funcs", type=int, default=500, help="最多反编译函数数（默认 500）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    target = os.path.abspath(a.file)
    if not os.path.isfile(target):
        return error_out("读不到文件：%s" % target, a.json)
    timeout = max(30, int(a.timeout))
    headless, home, searched = detect_ghidra(a.ghidra_home.strip())

    if not headless:
        obj = {
            "ok": True, "available": False, "decompiled": False, "status": "ghidra_not_found",
            "file": target, "searched": searched,
            "install_hint": "安装 Ghidra（https://ghidra-sre.org/ ，需 JDK 17+），设置环境变量 GHIDRA_HOME 指向安装根目录，或下次运行时填写 ghidra_home 参数。",
            "command_template": '"<GHIDRA_HOME>/support/analyzeHeadless" <project_dir> CTFkitProj -import "%s" -scriptPath "%s" -postScript %s -deleteProject' % (target, SCRIPT_DIR, SCRIPT_NAME),
            "notes": "未安装 Ghidra 不影响静态分流；可继续用 rev_compiler_id / deep_triage / 载体专用工具，或安装后重跑本步骤。",
        }
        log = [
            "[Ghidra] 未找到 analyzeHeadless（已查：%s）" % ", ".join(searched[-5:] or ["?"]),
            "  安装提示：" + obj["install_hint"],
            "  手动命令模板：",
            "    " + obj["command_template"],
        ]
        return emit(obj, a.json, log)

    out_dir = os.path.abspath(a.out) if a.out else tempfile.mkdtemp(prefix="ctfkit-ghidra-")
    os.makedirs(out_dir, exist_ok=True)
    project_dir = os.path.join(out_dir, "ghidra_project")
    os.makedirs(project_dir, exist_ok=True)
    base = os.path.basename(target) or "target"
    digest = hashlib.sha1((target + str(os.path.getsize(target))).encode("utf-8", "ignore")).hexdigest()[:8]
    proj_name = "CTFkitProj_%s_%s" % ("".join(ch if ch.isalnum() else "_" for ch in base)[:20], digest)
    cmd = _build_command(headless, project_dir, proj_name, target, timeout)
    env = os.environ.copy()
    env["CTFKIT_GHIDRA_OUT"] = out_dir
    env["CTFKIT_GHIDRA_MAX_FUNCS"] = str(max(1, int(a.max_funcs)))
    t0 = time.time()
    rc = None
    stdout = ""
    stderr = ""
    timed_out = False
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, timeout=timeout + 30)
        rc = proc.returncode
        stdout = proc.stdout.decode("utf-8", "replace")
        stderr = proc.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        timed_out = True
        stdout = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, (bytes, bytearray)) else (e.stdout or "")
        stderr = (e.stderr or b"").decode("utf-8", "replace") if isinstance(e.stderr, (bytes, bytearray)) else (e.stderr or "")
    except OSError as e:
        return error_out("启动 analyzeHeadless 失败：%s" % e, a.json)
    elapsed = round(time.time() - t0, 2)

    decomp_path = os.path.join(out_dir, "decompiled.c")
    funcs_path = os.path.join(out_dir, "functions.txt")
    summary_path = os.path.join(out_dir, "summary.json")
    has_decomp = os.path.isfile(decomp_path)
    has_funcs = os.path.isfile(funcs_path)
    func_count = 0
    func_dec = 0
    summary = None
    if os.path.isfile(summary_path):
        try:
            summary = json.loads(read_file(summary_path, 1024 * 1024).decode("utf-8", "replace"))
            func_count = int(summary.get("functions", 0))
            func_dec = int(summary.get("decompiled", 0))
        except Exception:
            summary = None
    if func_count == 0 and has_funcs:
        try:
            func_count = sum(1 for ln in open(funcs_path, "r", encoding="utf-8", errors="replace") if ln.strip())
        except OSError:
            pass
    decomposed = bool(has_decomp and os.path.getsize(decomp_path) > 0)
    decomp_excerpt = ""
    flags = []
    if has_decomp:
        raw = read_file(decomp_path, 4 * 1024 * 1024)
        flags = uniq_keep(find_flags(raw))
        decomp_excerpt = raw.decode("utf-8", "replace")[:6000]
    if has_funcs:
        rawf = read_file(funcs_path, 1024 * 1024)
        flags = uniq_keep(flags + find_flags(rawf))
    success = (rc == 0) and decomposed
    status = "decompiled" if success else ("timeout" if timed_out else "ghidra_failed")
    obj = {
        "ok": True if (success or not timed_out) else False,
        "available": True,
        "decompiled": decomposed,
        "status": status,
        "file": target,
        "ghidra_home": home,
        "headless": headless,
        "command": _fmt_cmd(cmd),
        "out_dir": out_dir,
        "functions_count": func_count,
        "decompiled_count": func_dec,
        "decompiled_file": decomp_path if has_decomp else "",
        "functions_file": funcs_path if has_funcs else "",
        "excerpt": decomp_excerpt,
        "flags": flags,
        "elapsed_s": elapsed,
        "returncode": rc,
        "stdout_tail": tail_text(stdout, 1200),
        "stderr_tail": tail_text(stderr, 1200),
        "summary": summary,
    }
    if success:
        obj["notes"] = "已导出反编译 C 伪代码（前 %d 函数）到 out_dir；可继续 grep flag / 查看函数清单。" % func_count
        log = [
            "[Ghidra] 反编译完成：%s（%s）" % (target, os.path.basename(headless)),
            "  函数 %d 个，成功反编译 %d 个，耗时 %.1fs" % (func_count, func_dec, elapsed),
            "  decompiled.c：%s" % decomp_path,
            "  functions.txt：%s" % funcs_path,
        ]
        if flags:
            log.append("  FLAGS: " + ", ".join(flags))
        return emit(obj, a.json, log)
    obj.setdefault("notes", "Ghidra 已找到但本次未产出反编译结果；检查 stderr_tail / 目标文件是否被 Ghidra 支持。")
    log = [
        "[Ghidra] 未能完成反编译（status=%s，rc=%s，耗时 %.1fs）" % (status, rc, elapsed),
        "  命令：" + obj["command"],
        "  stderr：" + (obj["stderr_tail"][-500:] or "(空)"),
    ]
    emit(obj, a.json, log)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
