#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify.py — CTFkit 一键校验（T16）：把本机所有测试串起来跑一遍。

用法（在 ctfkit 目录下）：
    python tools/verify.py                 # 默认 full：Python 侧 71 套 500 条测试（72 步）
    python tools/verify.py --audit         # 不跑测试，秒级自检：登记表/文件存在/覆盖/标签条数/LabMeta 计数/打包镜像同步（--json 可机读）
    python tools/verify.py --tier smoke     # 只跑契约（compileall + manifest，约 2 秒）
    python tools/verify.py --tier fast      # 静态集（契约+靶场+最近两轮）+ 按历史耗时自适应补齐不足 90 秒的步骤
    python tools/verify.py --timings        # 只打印历史耗时表（verify_timings.json），不执行
    python tools/verify.py --no-save        # 不把本轮耗时写入 verify_timings.json
    python tools/verify.py --since-git --tier fast  # 按 git status 改动路径自动并入对应测试（无 git 静默降级）
    python tools/verify.py --list [--tier fast]  # 只列步骤与档位归属，不执行（manifest / 基础 5 套 / r8 扩展 4 套 / automation 4 套 / r11+r12 web+reverse 4 套 / r13 recipe / r14 3 套 / r15 3 套 / r16 3 套 + r16 recipes / r17 3 套 / r20 7 套 + r20 recipes / r21 区块链新方向 1 套 / r22 区块链扩到 16 1 套 + r22 移动端新方向 1 套 / r23 移动端扩到 16 1 套 + r23 云安全新方向 1 套 + r23 新配方 1 套 / r24 隐式不变量 + 猴子 + ABI 黄金向量 1 套 / r25 定时巡检 7 个 1 套 / r26 巡检增强 告警·diff·通知·对比 1 套 / r27 巡检维护·趋势·任务·重构 1 套 / r28 巡检配方真跑 1 套 + 属性矩阵 1 套 / r29 新手村靶场 34 关 1 套（7 条） / r30 靶场有趣文案 + 旧 14 关两阶段 Boss 彩蛋 + QA 回归 1 套（6 条） / r31 学习模式题解 1 套（5 条）+ 学习·题解 4 个脚本 1 套（6 条） / r32 Flag 提交 + 进度同步 1 套（4 条））
    python tools/verify.py --kotlin        # 额外跑 Kotlin 侧 3 个 Gradle 自测（selfTest / t07Test / t08Test）
    python tools/verify.py --kotlin-only   # 只跑 Kotlin 侧

说明：
  * Python 测试只用标准库，子进程各自独立（互不影响工作目录）。
  * Kotlin 自测需要 JDK 21（Miuix 0.9.4 要求）+ Gradle 9.5.0；gradle 路径按 CTFKIT_GRADLE 环境变量 →
    ~/.gradle/wrapper/dists/gradle-9.5.0-all/*/gradle-9.5.0/bin/gradle.bat → PATH 里的 gradle 依次查找；
    JAVA_HOME 没设且存在 ~/toolchains/jdk-21.0.2 时自动用它。
  * 本机 Gradle 9.5.0 偶发「构建完客户端不退出」：Kotlin 步骤改为盯 ~/.gradle/daemon/9.5.0 的 daemon 日志，
    看到 BUILD SUCCESSFUL/FAILED + 各套 “N passed, 0 failed” 行即判定并主动结束挂住的客户端（不再误报 FAIL）。
  * 退出码 0 = 全部通过；1 = 有失败（会打印失败那一步的 stdout/stderr 尾部）。
"""
import argparse
import ast
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GRADLE_DAEMON_DIR = os.path.expanduser(r"~/.gradle/daemon/9.5.0")
# 第 37 轮（S2）：耗时自适应。每次 Python 步骤跑完把本步耗时追加进 verify_timings.json（每步留最近 3 次），
# fast 档在静态集合之外按「中位数耗时从小到大」贪心装入 default 步骤，总预算 90 秒。
TIMINGS_FILE = os.environ.get("CTFKIT_VERIFY_TIMINGS") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "verify_timings.json")
FAST_BUDGET = 90.0
KEEP_SAMPLES = 3

PY_STEPS = [
    ("全脚本语法编译（compileall）", [os.path.join("tools", "compile_check.py")], 120, {"contract"}),
    ("manifest 契约测试（9）", ["tests/test_manifest.py"], 120, {"contract"}),
    ("crypto 工具行为测试（24）", ["tests/test_crypto_tools.py"], 300, {"default"}),
    ("misc 工具行为测试（13）", ["tests/test_misc_tools.py"], 300, {"default"}),
    ("pwn 工具行为测试（14）", ["tests/test_pwn_tools.py"], 300, {"default"}),
    ("ai_security 工具行为测试（12）", ["tests/test_ai_security_tools.py"], 300, {"default"}),
    ("sqli-kit 属性/行为测试（14）", ["scripts/web/tests/test_properties.py"], 300, {"default"}),
    ("r8 扩展 crypto（7）", ["tests/test_r8_crypto.py"], 180, {"default"}),
    ("r8 扩展 misc（6）", ["tests/test_r8_misc.py"], 180, {"default"}),
    ("r8 扩展 pwn（6）", ["tests/test_r8_pwn.py"], 180, {"default"}),
    ("r8 扩展 ai_security（6）", ["tests/test_r8_ai.py"], 180, {"default"}),
    ("r8 新方向 automation（7）", ["tests/test_automation_tools.py"], 240, {"default"}),
    ("r9 automation 扩充（10）", ["tests/test_automation2_tools.py"], 240, {"default"}),
    ("r10 automation 扩充（7）", ["tests/test_automation3_tools.py"], 240, {"default"}),
    ("r11 web 扩展（6）", ["tests/test_r11_web_tools.py"], 180, {"default"}),
    ("r11 reverse 扩展（6）", ["tests/test_r11_reverse_tools.py"], 180, {"default"}),
    ("r12 web 扩展（6）", ["tests/test_r12_web_tools.py"], 180, {"default"}),
    ("r12 reverse 扩展（6）", ["tests/test_r12_reverse_tools.py"], 180, {"default"}),
    ("r13 一键做题 recipe（6）", ["tests/test_r13_recipe_tools.py"], 240, {"default"}),
    ("r14 流量分析（5）", ["tests/test_traffic_tools.py"], 140, {"default"}),
    ("r14 取证（6）", ["tests/test_forensics_tools.py"], 140, {"default"}),
    ("r14 内核（5）", ["tests/test_kernel_tools.py"], 140, {"default"}),
    ("r15 流量加深（5）", ["tests/test_r15_traffic_tools.py"], 140, {"default"}),
    ("r15 取证加深（5）", ["tests/test_r15_forensics_tools.py"], 140, {"default"}),
    ("r15 内核加深（5）", ["tests/test_r15_kernel_tools.py"], 260, {"default"}),
    ("r16 流量加深（5）", ["tests/test_r16_traffic_tools.py"], 140, {"default"}),
    ("r16 取证加深（5）", ["tests/test_r16_forensics_tools.py"], 140, {"default"}),
    ("r16 内核加深（5）", ["tests/test_r16_kernel_tools.py"], 140, {"default"}),
    ("r16 新方向配方真跑（5）", ["tests/test_r16_recipes.py"], 240, {"default"}),
    ("r17 流量扩到 16（5）", ["tests/test_r17_traffic_tools.py"], 240, {"default"}),
    ("r17 取证扩到 16（5）", ["tests/test_r17_forensics_tools.py"], 240, {"default"}),
    ("r17 内核扩到 16（5）", ["tests/test_r17_kernel_tools.py"], 240, {"default"}),
    ("r20 流量扩到 20（5）", ["tests/test_r20_traffic_tools.py"], 240, {"default"}),
    ("r20 取证扩到 20（5）", ["tests/test_r20_forensics_tools.py"], 240, {"default"}),
    ("r20 内核扩到 20（5）", ["tests/test_r20_kernel_tools.py"], 240, {"default"}),
    ("r20 crypto 扩到 16（7）", ["tests/test_r20_crypto_tools.py"], 240, {"default"}),
    ("r20 misc 扩到 16（7）", ["tests/test_r20_misc_tools.py"], 240, {"default"}),
    ("r20 pwn 扩到 16（7）", ["tests/test_r20_pwn_tools.py"], 240, {"default"}),
    ("r20 ai_security 扩到 16（7）", ["tests/test_r20_ai_tools.py"], 240, {"default"}),
    ("r20 新配方真跑（7）", ["tests/test_r20_recipes.py"], 300, {"default"}),
    ("r21 区块链新方向（9）", ["tests/test_r21_blockchain_tools.py"], 240, {"default"}),
    ("r22 区块链扩到 16（9）", ["tests/test_r22_blockchain_tools.py"], 300, {"default"}),
    ("r22 移动端新方向（9）", ["tests/test_r22_mobile_tools.py"], 240, {"default"}),
    ("r23 移动端扩到 16（9）", ["tests/test_r23_mobile_tools.py"], 240, {"default"}),
    ("r23 云端安全新方向（9）", ["tests/test_r23_cloud_tools.py"], 240, {"default"}),
    ("r23 新配方 2 个（3）", ["tests/test_r23_recipes.py"], 300, {"default"}),
    ("r24 隐式不变量 + 猴子 + ABI 黄金向量（11）", ["tests/test_r24_invariants.py"], 600, {"heavy"}),
    ("r25 定时巡检 7 个（9）", ["tests/test_r25_watch_tools.py"], 300, {"default"}),
    ("r26 巡检增强 告警·diff·通知·对比（8）", ["tests/test_r26_watch2_tools.py"], 300, {"default"}),
    ("r27 巡检维护·趋势·任务·重构（9）", ["tests/test_r27_watch3_tools.py"], 300, {"default"}),
    ("r28 定时巡检配方真跑（4）", ["tests/test_r28_watch_recipes.py"], 300, {"default"}),
    ("r28 watch 属性矩阵（7）", ["tests/test_r28_watch_props.py"], 240, {"default"}),
    ("r29 新手村靶场（7）", ["tests/test_r29_lab.py"], 120, {"lab"}),
    ("r30 靶场趣味文案+两阶段（6）", ["tests/test_r30_lab_story_stages.py"], 120, {"lab"}),
    ("r31 学习模式题解（5）", ["tests/test_r31_lab_guides.py"], 120, {"lab"}),
    ("r31 学习·题解脚本（6）", ["tests/test_r31_study_tools.py"], 180, {"default"}),
    ("r32 Flag 提交+进度同步（4）", ["tests/test_r32_flag_submit_progress.py"], 120, {"lab"}),
    ("r33 Cloud 策略与 CI 治理 4 脚本（6）", ["tests/test_r33_cloud_tools.py"], 180, {"default"}),
    ("r33 靶场进度持久化（3）", ["tests/test_r33_persistence.py"], 180, {"lab"}),
    ("r34 AI/Misc/Crypto 各 +4 共 12 脚本（15）", ["tests/test_r34_tools.py"], 240, {"default"}),
    ("r34 学习模式下一关推荐（4）", ["tests/test_r34_lab_next.py"], 180, {"lab"}),
    ("r35 Pwn 扩到 20 的 4 脚本（6）", ["tests/test_r35_pwn_tools.py"], 240, {"default"}),
    ("r36 校验分层不变量（8）", ["tests/test_r36_verify_tiers.py"], 120, {"default"}),
    ("r37 S2 耗时自适应不变量（6）", ["tests/test_r37_verify_timings.py"], 120, {"default"}),
    ("r38 S3 --since-git 变更驱动（6）", ["tests/test_r38_verify_since_git.py"], 120, {"default"}),
    ("r39 靶场错题本（6）", ["tests/test_r39_mistakes.py"], 180, {"lab"}),
    ("r40 内置字典：哈希识别/爆破+目录探测（6）", ["tests/test_r40_builtin_dicts.py"], 240, {"default"}),
    ("r42 automation 运维/自愈+文件批处理+JSONL（11）", ["tests/test_r42_automation_ops.py"], 240, {"default"}),
    ("r45 新手学院 + Reverse/Misc 新题（4）", ["tests/test_r45_academy_arena.py"], 180, {"lab"}),
    ("r46 靶场 Crypto+Pwn 新题（4）", ["tests/test_r46_arena_crypto_pwn.py"], 180, {"lab"}),
    ("r47 UI 文案口径 + 版本同步不变量（5）", ["tests/test_r47_ui_polish.py"], 120, {"default"}),
    ("r49 校验自检审计 + 打包镜像同步（5）", ["tests/test_r49_selfcheck_audit.py"], 120, {"default"}),
]
GRADLE_TASKS = [("Kotlin 自测 selfTest/t07Test/t08Test", ["--no-daemon", "--console=plain", "selfTest", "t07Test", "t08Test"], 1200)]


def find_gradle():
    cand = os.environ.get("CTFKIT_GRADLE")
    if cand and os.path.isfile(cand):
        return cand
    hits = glob.glob(os.path.expanduser(r"~/.gradle/wrapper/dists/gradle-9.5.0-all/*/gradle-9.5.0/bin/gradle.bat"))
    if hits:
        return hits[0]
    return shutil.which("gradle") or shutil.which("gradle.bat")


def run_step(name, cmd, timeout, env=None):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=env)
        code, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as ex:
        code, out, err = 124, str(ex.stdout or ""), "TIMEOUT after %ss" % timeout
    dur = time.time() - t0
    tail_lines = [l.strip() for l in out.splitlines() if ("passed" in l and "failed" in l) or l.startswith("FAIL") or "BUILD SUCCESSFUL" in l or "BUILD FAILED" in l]
    print("[%s] %-40s %6.1fs  %s" % ("PASS" if code == 0 else "FAIL", name, dur, (" | ".join(tail_lines[-2:]))[:140]))
    if code != 0:
        print("---- stdout 最后 25 行 ----")
        print("\n".join(out.splitlines()[-25:]))
        print("---- stderr 最后 15 行 ----")
        print("\n".join(err.splitlines()[-15:]))
    return code == 0, dur


def _daemon_sizes():
    return {p: os.path.getsize(p) for p in glob.glob(os.path.join(GRADLE_DAEMON_DIR, "daemon-*.out.log"))}


def _daemon_new_text(before):
    """返回自 before 快照以来所有 daemon 日志的新增文本（本机 Gradle 9.5.0 偶发构建完不退出，改看 daemon 日志里的 BUILD 结果）。"""
    chunks = []
    for p in glob.glob(os.path.join(GRADLE_DAEMON_DIR, "daemon-*.out.log")):
        off = before.get(p, 0)
        try:
            if os.path.getsize(p) < off:
                off = 0
            with open(p, "rb") as f:
                f.seek(off)
                chunks.append(f.read().decode("utf-8", "replace"))
        except OSError:
            pass
    return "".join(chunks)


def run_gradle_step(name, cmd, timeout, env=None):
    """跑 Gradle 自测；对抗「构建完客户端不退出」：盯 daemon 日志里的 BUILD SUCCESSFUL/FAILED，确认后主动结束挂住的客户端。"""
    t0 = time.time()
    before = _daemon_sizes()
    tmp_path = os.path.join(tempfile.gettempdir(), "ctfkit-verify-gradle-%d.log" % os.getpid())
    verdict = None  # ("ok"|"fail", tail_lines)
    rc = None
    with open(tmp_path, "w", encoding="utf-8", errors="replace") as fo:
        p = subprocess.Popen(cmd, cwd=ROOT, stdout=fo, stderr=subprocess.STDOUT, env=env)
        while time.time() - t0 < timeout:
            rc = p.poll()
            if rc is not None:
                break
            new = _daemon_new_text(before)
            passed = [l.strip() for l in new.splitlines() if ("passed," in l and "failed" in l)]
            good = "BUILD SUCCESSFUL in" in new
            bad = ("BUILD FAILED" in new) or ("FAILURE: Build failed" in new)
            if good or bad:
                ok = good and not bad and bool(passed) and all(", 0 failed" in x for x in passed)
                verdict = ("ok" if ok else "fail", passed[-6:] + [("BUILD SUCCESSFUL" if good else "BUILD FAILED")])
                # 给客户端几秒钟正常退出；还不退就结束它（结果已由 daemon 日志确认）
                for _ in range(10):
                    if p.poll() is not None:
                        break
                    time.sleep(1)
                if p.poll() is None:
                    try:
                        p.kill()
                        p.wait(timeout=10)
                    except Exception:
                        pass
                break
            time.sleep(2)
        else:
            try:
                p.kill()
                p.wait(timeout=10)
            except Exception:
                pass
            verdict = ("fail", ["TIMEOUT after %ss" % timeout])
    dur = time.time() - t0
    try:
        out = open(tmp_path, encoding="utf-8", errors="replace").read()
    except OSError:
        out = ""
    try:
        os.remove(tmp_path)
    except OSError:
        pass

    if verdict is None:
        # 进程自己正常结束了：按退出码与输出判
        lines = [l.strip() for l in out.splitlines() if ("passed," in l and "failed" in l) or "BUILD SUCCESSFUL" in l or "BUILD FAILED" in l]
        ok = rc == 0 and "BUILD FAILED" not in out
        tail = lines[-3:]
    else:
        ok = verdict[0] == "ok"
        tail = verdict[1]
    print("[%s] %-40s %6.1fs  %s" % ("PASS" if ok else "FAIL", name, dur, (" | ".join(tail))[:160]))
    if not ok:
        print("---- gradle 输出最后 25 行 ----")
        print("\n".join(out.splitlines()[-25:]))
    return ok


def _basenames(args):
    return [os.path.basename(a) for a in args]


def _round_of(name):
    m = re.search(r"test_r(\d+)_", name)
    return int(m.group(1)) if m else None


def load_timings(path=None):
    """读耗时文件。任何损坏（缺失/坏 JSON/字段类型不对/负数）一律回退为空表，不抛异常。"""
    path = path or TIMINGS_FILE
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    steps = raw.get("steps")
    if not isinstance(steps, dict):
        return {}
    out = {}
    for name, vals in steps.items():
        if not isinstance(name, str) or not isinstance(vals, list):
            continue
        nums = []
        for v in vals:
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                continue
            if v < 0 or v != v:  # 负数 / NaN
                continue
            nums.append(float(v))
        if nums:
            out[name] = nums[-KEEP_SAMPLES:]
    return out


def median(vals):
    s = sorted(vals)
    n = len(s)
    if n == 0:
        return None
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def record_timings(durs, path=None):
    """把本轮每步耗时追加进耗时文件（每步保留最近 KEEP_SAMPLES 次）；原子写。失败静默（不影响校验结果）。"""
    path = path or TIMINGS_FILE
    old = load_timings(path)
    for name, dur in durs.items():
        old.setdefault(name, [])
        old[name] = (old[name] + [round(float(dur), 2)])[-KEEP_SAMPLES:]
    # 只保留当前仍存在的步骤，避免历史遗留垃圾
    live = {s[0] for s in PY_STEPS}
    old = {k: v for k, v in old.items() if k in live}
    data = {"updated": time.strftime("%Y-%m-%dT%H:%M:%S"), "keep": KEEP_SAMPLES, "steps": old}
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
    except OSError:
        pass
    return old


def select_steps(tier, steps=None, timings=None, budget=None):
    """按档位挑步骤。语义：smoke ⊆ fast ⊆ full，判定逻辑完全相同，只是跑得少。

    fast = 静态集合（contract + lab + 最近两轮）∪ 按中位数耗时贪心装入预算的 default 步骤；
    heavy 永不进 fast；timings 为空或损坏时只返回静态集合（即 S1 行为）。
    """
    steps = PY_STEPS if steps is None else steps
    if tier not in ("smoke", "fast", "full"):
        raise ValueError("未知档位: %r（可选 smoke / fast / full）" % (tier,))
    if tier == "full":
        return list(steps)
    if tier == "smoke":
        return [s for s in steps if "contract" in s[3]]
    # 最近两轮「有 Python 测试」的轮次（中间可能夹着纯 GUI/文档补丁轮，例如 r41 无独立测试文件）
    rounds = sorted({r for r in (_round_of(_basenames(s[1])[0]) for s in steps) if r})
    recent_rounds = set(rounds[-2:]) if rounds else set()
    picked = []
    extra = []
    for s in steps:
        tags = s[3]
        if "heavy" in tags:
            continue
        base = _basenames(s[1])[0]
        r = _round_of(base)
        if "contract" in tags or "lab" in tags or (r is not None and r in recent_rounds):
            picked.append(s)
        else:
            extra.append(s)
    if timings is None:
        timings = load_timings()
    if not timings:
        return picked
    budget = FAST_BUDGET if budget is None else budget
    used = sum(median(timings.get(s[0], [])) or 0.0 for s in picked)
    # 已知耗时的 default 步骤按耗时升序贪心装入，装不下就跳过
    cand = []
    for s in extra:
        m = median(timings.get(s[0], []))
        if m is not None and m > 0:
            cand.append((m, s))
    cand.sort(key=lambda x: x[0])
    for m, s in cand:
        if used + m <= budget:
            picked.append(s)
            used += m
    # 保持与 PY_STEPS 一致的声明顺序（便于输出稳定）
    order = {s[0]: i for i, s in enumerate(steps)}
    picked.sort(key=lambda s: order[s[0]])
    return picked


def git_changed_paths(repo=None, runner=None):
    """读 git status --porcelain 的改动路径（含未跟踪）。没装 git / 不是仓库 / 任何异常 → 返回 []，静默降级。"""
    repo = repo or ROOT
    try:
        if runner is None:
            p = subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True,
                               text=True, encoding="utf-8", errors="replace", timeout=15)
            if p.returncode != 0:
                return []
            out = p.stdout
        else:
            out = runner() or ""
    except Exception:
        return []
    paths = []
    for line in out.splitlines():
        if len(line) < 4:
            continue
        rest = line[3:].strip()
        if not rest:
            continue
        if " -> " in rest:  # rename: 取新路径
            rest = rest.split(" -> ", 1)[1].strip()
        if rest.startswith('"') and rest.endswith('"'):
            rest = rest[1:-1]
        paths.append(rest.replace("\\", "/"))
    return paths


def _manifest_entries():
    """读 scripts/manifest.json：scripts/... 相对路径 → 工具 id；失败返回 {}（不抛异常）。"""
    try:
        with open(os.path.join(ROOT, "scripts", "manifest.json"), "r", encoding="utf-8") as f:
            m = json.load(f)
        out = {}
        for t in m.get("tools", []):
            entry = str(t.get("entry", "")).replace("\\", "/")
            if entry:
                out[entry] = t.get("id", "")
        return out
    except Exception:
        return {}


def _test_files(steps):
    out = []
    for s in steps:
        for a in s[1]:
            if os.path.basename(a).startswith("test_") or a.endswith("test_properties.py"):
                out.append((s, a))
                break
    return out


def map_changed_paths(changed, steps=None):
    """把改动路径映射到应该跑的步骤（保持 PY_STEPS 顺序）。返回 (steps, notes)。

    规则（设计稿 §4.3）：
      * scripts/web/lab/* 或 _lab_guides.py → 全部 lab 步骤；
      * scripts/manifest.json / tools/build_manifest.py → 全部 contract 步骤；
      * tests/test_*.py → 该测试本身；
      * scripts/<cat>/<x>.py → 在测试源码里搜该工具 id 或 scripts 内相对路径（crypto/x.py），命中即并入；找不到 → 加 contract 并提示；
      * src/main/kotlin/** → 只给提示（Kotlin 步需 --kotlin），不硬塞 Python 步骤；
      * tools/verify.py / tools/compile_check.py → contract + 源码里引用了它的测试（r36/r37/r38）。
    """
    steps = PY_STEPS if steps is None else steps
    order = {s[0]: i for i, s in enumerate(steps)}
    by_basename = {}
    for s in steps:
        for a in s[1]:
            by_basename.setdefault(os.path.basename(a), s)
    selected = {}
    notes = []
    changed = [str(p).replace("\\", "/").lstrip("./") for p in (changed or [])]

    def add(step, why):
        if step[0] not in selected:
            selected[step[0]] = step
            notes.append("+ %s（%s）" % (step[0], why))

    if any(p.startswith("scripts/web/lab/") or "/web/lab/" in p or p.endswith("vuln_lab.py") or p.endswith("_lab_guides.py") for p in changed):
        for s in steps:
            if "lab" in s[3]:
                add(s, "靶场改动")
    if any(p in ("scripts/manifest.json", "tools/build_manifest.py") for p in changed):
        for s in steps:
            if "contract" in s[3]:
                add(s, "manifest 改动")

    manifest = _manifest_entries()
    # 变更驱动自身的测试里嵌有示例路径（libc_id.py 等），不能拿它当「谁引用了这个脚本」的证据，否则永远自命中
    META_TESTS = {"tests/test_r38_verify_since_git.py"}
    test_steps = [(s, rel) for s, rel in _test_files(steps) if rel not in META_TESTS]
    cache = {}

    def test_text(rel):
        if rel not in cache:
            try:
                cache[rel] = open(os.path.join(ROOT, rel), "r", encoding="utf-8", errors="replace").read()
            except OSError:
                cache[rel] = ""
        return cache[rel]

    for p in changed:
        base = os.path.basename(p)
        if p.startswith("src/main/kotlin/") or p.endswith(".kt"):
            notes.append("! Kotlin 改动 %s：Python 档位不含 Kotlin，需要时加 --kotlin" % p)
            continue
        if base in by_basename and (base.startswith("test_") or p.endswith("test_properties.py")):
            add(by_basename[base], "改测试本身")
            continue
        if p in ("tools/verify.py", "tools/compile_check.py"):
            for s in steps:
                if "contract" in s[3]:
                    add(s, "校验脚本改动")
            needle = base
            for s, rel in test_steps:
                if needle in test_text(rel):
                    add(s, "测试引用了 %s" % needle)
            continue
        if p.startswith("scripts/") and p.endswith(".py"):
            tid = manifest.get(p, "")
            rel = p[len("scripts/"):]
            hit = False
            for s, trel in test_steps:
                txt = test_text(trel)
                if (tid and tid in txt) or rel in txt:
                    add(s, "改动脚本 %s" % p)
                    hit = True
            if not hit:
                for s in steps:
                    if "contract" in s[3]:
                        add(s, "改动脚本 %s（未找到专属测试，跑契约）" % p)
            continue

    ordered = sorted(selected.values(), key=lambda s: order.get(s[0], 10**6))
    return ordered, notes


def print_steps(tier, timings=None):
    timings = load_timings() if timings is None else timings
    chosen = {s[0] for s in select_steps(tier, timings=timings)}
    for s in PY_STEPS:
        mark = "*" if s[0] in chosen else " "
        med = median(timings.get(s[0], []))
        ms = ("%.1fs" % med) if med is not None else "-"
        print("%s %-46s %-22s limit=%ss  median=%s" % (mark, s[0], ",".join(sorted(s[3])), s[2], ms))
    est = sum(median(timings.get(s[0], [])) or 0.0 for s in PY_STEPS if s[0] in chosen)
    print("\n共 %d 步；%s 档选中 %d 步；按历史中位数估计 %.1fs" % (len(PY_STEPS), tier, len(chosen), est))


def print_timings(timings=None):
    timings = load_timings() if timings is None else timings
    if not timings:
        print("（暂无耗时数据：先跑一次 verify.py 或 verify.py --tier fast）")
        return
    rows = []
    for s in PY_STEPS:
        vals = timings.get(s[0], [])
        if vals:
            rows.append((median(vals), s[0], vals))
    rows.sort(reverse=True)
    for med, name, vals in rows:
        print("%7.1fs  median  %-46s samples=%s" % (med, name, ",".join("%.1f" % v for v in vals)))
    print("\n已记录 %d / %d 步；fast 预算 %.0fs" % (len(rows), len(PY_STEPS), FAST_BUDGET))


# 第 49 轮（v1.13.2）：verify 自检审计（--audit）。不跑测试，只校验登记表与仓库不变量，秒级完成，适合发布前/CI 快速门禁。
LEGACY_TEST_FILES = {"tests/test_extra_tools.py", "tests/test_round8.py"}  # 第 8 轮合并版遗留副本（已被 test_r8_* 拆分替代，未登记）
MIRROR_PAIRS = [
    ("scripts/manifest.json", "packaging/resources/scripts/manifest.json"),
    ("scripts/academy/academy.json", "packaging/resources/scripts/academy/academy.json"),
    ("scripts/web/lab/_arena.py", "packaging/resources/scripts/web/lab/_arena.py"),
    ("scripts/web/lab/_lab_guides.py", "packaging/resources/scripts/web/lab/_lab_guides.py"),
    ("scripts/web/lab/vuln_lab.py", "packaging/resources/scripts/web/lab/vuln_lab.py"),
]


def _ast_test_count(path):
    try:
        tree = ast.parse(open(path, encoding="utf-8").read())
    except (OSError, SyntaxError):
        return None
    return sum(1 for n in tree.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_"))


def audit_repo():
    """audit_repo() -> dict：步骤名/文件存在/覆盖/标签条数/LabMeta 计数/打包镜像 六类不变量。"""
    issues, warnings = [], []
    seen_names, seen_files = set(), set()
    for name, rel_args, _timeout, _tags in PY_STEPS:
        if name in seen_names:
            issues.append("重复步骤名: %s" % name)
        seen_names.add(name)
        if not rel_args:
            issues.append("步骤没有测试文件: %s" % name)
        for rel in rel_args:
            if rel in seen_files:
                issues.append("测试文件重复登记: %s" % rel)
            seen_files.add(rel)
            if not os.path.isfile(os.path.join(ROOT, rel)):
                issues.append("测试文件不存在: %s（%s）" % (rel, name))
    test_steps, total_cases = 0, 0
    for name, rel_args, _timeout, _tags in PY_STEPS:
        counts = []
        for rel in rel_args:
            if not rel.endswith(".py"):
                continue
            c = _ast_test_count(os.path.join(ROOT, rel))
            if c is None:
                issues.append("测试文件无法解析: %s" % rel)
                c = 0
            if c > 0:
                counts.append(c)
        if not counts:
            continue  # compileall 等非测试步骤
        test_steps += 1
        step_cases = sum(counts)
        total_cases += step_cases
        m = re.search(r"（(\d+)）\s*$", name)
        if not m:
            issues.append("测试步骤缺少（条数）标签: %s" % name)
        elif int(m.group(1)) != step_cases:
            issues.append("步骤标签条数不符: %s 标签（%d）实际 %d" % (name, int(m.group(1)), step_cases))
    all_tests = sorted("tests/%s" % os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "tests", "test_*.py")))
    for rel in all_tests:
        if rel in seen_files:
            continue
        if rel in LEGACY_TEST_FILES:
            warnings.append("遗留副本未登记（已由 r8 拆分测试替代）: %s" % rel)
        else:
            issues.append("测试文件未登记 verify: %s" % rel)
    data_kt = os.path.join(ROOT, "src", "main", "kotlin", "ctfkit", "Data.kt")
    consts = {}
    try:
        m = re.search(r"object LabMeta\s*\{(.*?)\}", open(data_kt, encoding="utf-8").read(), re.S)
        if m:
            consts = {k: int(v) for k, v in re.findall(r"const val (\w+) = (\d+)", m.group(1))}
    except OSError:
        pass
    if not consts:
        issues.append("Data.kt 缺少 LabMeta 常量块")
    else:
        if consts.get("TEST_SUITES") != test_steps:
            issues.append("LabMeta.TEST_SUITES=%s 与实际测试套 %d 不一致" % (consts.get("TEST_SUITES"), test_steps))
        if consts.get("TEST_CASES") != total_cases:
            issues.append("LabMeta.TEST_CASES=%s 与实际测试条 %d 不一致" % (consts.get("TEST_CASES"), total_cases))
    for rel_a, rel_b in MIRROR_PAIRS:
        pa, pb = os.path.join(ROOT, rel_a), os.path.join(ROOT, rel_b)
        try:
            if open(pa, "rb").read() != open(pb, "rb").read():
                issues.append("打包镜像不同步: %s ↔ %s" % (rel_a, rel_b))
        except OSError as e:
            issues.append("打包镜像读取失败: %s / %s（%s）" % (rel_a, rel_b, e))
    return {"ok": not issues, "steps": len(PY_STEPS), "test_suites": test_steps, "test_cases": total_cases,
            "legacy_ignored": sorted(r for r in LEGACY_TEST_FILES if r in all_tests), "issues": issues, "warnings": warnings}


def print_audit(rep, as_json=False):
    if as_json:
        print(json.dumps(rep, ensure_ascii=False, indent=1))
        return
    print("== verify --audit：%d 步 / %d 套 / %d 条 ==" % (rep["steps"], rep["test_suites"], rep["test_cases"]))
    for w in rep["warnings"]:
        print("  [warn] " + w)
    for it in rep["issues"]:
        print("  [ISSUE] " + it)
    print("audit: %s" % ("OK" if rep["ok"] else "FAIL（%d 个问题）" % len(rep["issues"])))


def main():
    ap = argparse.ArgumentParser(description="CTFkit 一键校验（分层：smoke / fast / full；可选 Kotlin Gradle 自测）")
    ap.add_argument("--tier", choices=["smoke", "fast", "full"], default="full",
                    help="全量档位（默认 full；smoke≈2s 只跑契约，fast≈90s 契约+靶场+最近两轮+按耗时自适应补齐）")
    ap.add_argument("--list", action="store_true", help="只打印步骤、档位归属与历史耗时，不执行")
    ap.add_argument("--timings", action="store_true", help="只打印历史耗时表，不执行")
    ap.add_argument("--audit", action="store_true", help="只做登记表自检（不跑测试）：步骤/文件存在/覆盖/标签条数/LabMeta 计数/打包镜像同步")
    ap.add_argument("--json", action="store_true", help="配合 --audit 输出 JSON")
    ap.add_argument("--no-save", action="store_true", help="不把本轮耗时写入 verify_timings.json")
    ap.add_argument("--since-git", action="store_true", help="按 git status 改动路径自动并入对应测试（无 git/非仓库静默降级）")
    ap.add_argument("--kotlin", action="store_true", help="额外跑 Kotlin 侧 Gradle 自测（selfTest / t07Test / t08Test）")
    ap.add_argument("--kotlin-only", action="store_true", help="只跑 Kotlin 侧")
    a = ap.parse_args()

    if a.audit:
        rep = audit_repo()
        print_audit(rep, as_json=a.json)
        return 0 if rep["ok"] else 1
    timings = load_timings()
    if a.timings:
        print_timings(timings)
        return 0
    if a.list:
        print_steps(a.tier, timings)
        return 0

    results = []
    durs = {}
    if a.since_git and not a.kotlin_only:
        changed = git_changed_paths(ROOT)
        mapped, notes = map_changed_paths(changed)
        if changed:
            print("== --since-git：检测到 %d 个改动路径，映射到 %d 步 ==" % (len(changed), len(mapped)))
            for n in notes:
                print("   " + n)
        else:
            print("== --since-git：未检测到 git 或工作区无改动，按档位正常选择 ==")
    if not a.kotlin_only:
        steps = select_steps(a.tier, timings=timings)
        if a.since_git and changed:
            have = {s[0] for s in steps}
            extra = [s for s in mapped if s[0] not in have]
            if extra:
                print("   额外并入：%s" % "、".join(s[0] for s in extra))
            steps = steps + extra
        est = sum(median(timings.get(s[0], [])) or 0.0 for s in steps)
        print("== verify tier=%s：%d / %d 步（历史中位数估计 %s） ==" %
              (a.tier, len(steps), len(PY_STEPS), ("%.1fs" % est) if est > 0 else "无数据"))
        for name, rel_args, timeout, _tags in steps:
            ok, dur = run_step(name, [sys.executable] + [os.path.join(ROOT, x) for x in rel_args], timeout)
            results.append(ok)
            durs[name] = dur
        if durs and not a.no_save:
            record_timings(durs)
    if a.kotlin or a.kotlin_only:
        gradle = find_gradle()
        if not gradle:
            print("[FAIL] 找不到 gradle（可设 CTFKIT_GRADLE 指向 gradle.bat）")
            results.append(False)
        else:
            env = dict(os.environ)
            if not env.get("JAVA_HOME"):
                jdk21 = os.path.expanduser(r"~/toolchains/jdk-21.0.2")
                if os.path.isdir(jdk21):
                    env["JAVA_HOME"] = jdk21
            for name, gargs, timeout in GRADLE_TASKS:
                results.append(run_gradle_step(name, [gradle] + gargs, timeout, env=env))

    ok = sum(1 for r in results if r)
    print("\nverify: %d/%d 步通过（tier=%s）%s" % (ok, len(results), a.tier, "" if ok == len(results) else "（有失败，见上）"))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
