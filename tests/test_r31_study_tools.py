#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r31_study_tools.py — 第 31 轮（v1.2.0）：automation 学习·题解 4 个新脚本行为测试。

覆盖（起真实 vuln_lab 子进程随机端口）：
  * manifest 注册：301 tools / automation 40 / 新子类 14_automation_study 含 4 个工具、联网标记正确；
  * study_plan：按难度（入门 15 / 简单 12 / 进阶 7）排序生成计划，--out 写 Markdown 34 个勾选框，坏 URL 友好退出 2；
  * study_progress：打卡幂等、--plan 百分比、计划外 id / 非法 id 拒绝、undone/reset、坏文件/写失败友好错误、不留 .tmp；
  * guide_export：导出 34 份 Markdown 题解（含知识点/答案）、单关 --id、--out 写文件、坏 id/坏 URL 退出 2；
  * study_quiz：同 seed 完全可复现、mode story/hint 与元数据对应、不泄露 flag、count 边界与非法参数退出 2；
  * 4 个脚本乱参不抛 Traceback 且退出码 ∈ 0/1/2。
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "scripts", "web", "lab", "vuln_lab.py")
AUTO = os.path.join(ROOT, "scripts", "automation")
MANIFEST = os.path.join(ROOT, "scripts", "manifest.json")
TMP = tempfile.mkdtemp(prefix="ctfkit-r31-study-")


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


PORT = free_port()
BASE = "http://127.0.0.1:%d" % PORT
proc = subprocess.Popen([sys.executable, LAB, "--port", str(PORT)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                        text=True, encoding="utf-8", errors="replace")
_t0 = time.time()
while time.time() - _t0 < 15:
    try:
        with urllib.request.urlopen(BASE + "/", timeout=1) as r:
            r.read()
        break
    except Exception:
        time.sleep(0.2)
else:
    proc.kill()
    raise RuntimeError("vuln_lab 启动超时")


def run_script(script, args, timeout=60):
    cmd = [sys.executable, os.path.join(AUTO, script)] + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, args, expect=0):
    code, out, err = run_script(script, args + ["--json"])
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def test_manifest_registration_and_network_flags():
    m = json.load(open(MANIFEST, encoding="utf-8"))
    ts = m["tools"]
    assert len(ts) == 331 and m["app"]["version"] == "1.13.4"
    auto = [t for t in ts if t["category"] == "automation"]
    assert len(auto) == 50
    study = [t for t in auto if t["group"] == "14_automation_study"]
    assert [t["id"] for t in study] == ["auto_study_plan", "auto_study_progress", "auto_guide_export", "auto_study_quiz"]
    by = {t["id"]: t for t in study}
    assert by["auto_study_progress"]["network"] is True  # 第 32 轮起 --sync 可联网同步到靶场
    for tid in ("auto_study_plan", "auto_study_progress", "auto_guide_export", "auto_study_quiz"):
        assert by[tid]["network"] is True, tid
    for tid, t in by.items():
        assert t["status"] == "ready" and t["checksum"], tid
        assert os.path.isfile(os.path.join(ROOT, "scripts", t["entry"])), tid


def test_study_plan_json_markdown_and_errors():
    j = run_json("study_plan.py", ["--url", BASE])
    assert j["ok"] is True and j["total"] == 54, j
    assert j["by_difficulty"] == {"入门": 22, "简单": 20, "进阶": 12}, j["by_difficulty"]
    assert j["stages2"] == 14
    plan = j["plan"]
    assert len(plan) == 54 and [p["order"] for p in plan] == list(range(1, 55))
    rank = {"入门": 0, "简单": 1, "进阶": 2}
    assert all(rank[plan[i]["difficulty"]] <= rank[plan[i + 1]["difficulty"]] for i in range(53)), "必须按入门→简单→进阶排序"
    assert plan[0]["difficulty"] == "入门" and plan[-1]["difficulty"] == "进阶"
    for p in plan:
        assert p["story"] and p["hint"] and p["guide"] == "/guide/%s" % p["id"], p
    md_path = os.path.join(TMP, "plan.md")
    j2 = run_json("study_plan.py", ["--url", BASE, "--out", md_path])
    assert j2["saved_to"] == md_path and j2.get("bytes", 0) > 2000
    md = open(md_path, encoding="utf-8").read()
    assert md.count("- [ ]") == 54 and "## 入门（22 关）" in md and "## 进阶（12 关）" in md
    assert "/guide/sqli_union" in md and "两阶段" in md
    # 坏 URL → 友好 JSON 错误 rc2
    bad = run_json("study_plan.py", ["--url", "http://127.0.0.1:1"], expect=2)
    assert bad["ok"] is False and bad["error"]


def test_study_progress_lifecycle_and_errors():
    f = os.path.join(TMP, "progress.json")
    j0 = run_json("study_progress.py", ["--file", f])
    assert j0["ok"] and j0["action"] == "status" and j0["count"] == 0 and j0["percent"] is None
    j1 = run_json("study_progress.py", ["--file", f, "--done", "robots,headers", "--total", "54"])
    assert j1["newly_done"] == ["robots", "headers"] and j1["count"] == 2 and j1["percent"] == 3.7, j1
    # 幂等：再打卡 robots 不改变 count，保留首次时间戳
    first = json.load(open(f, encoding="utf-8"))["done"]["robots"]["at"]
    j2 = run_json("study_progress.py", ["--file", f, "--done", "robots", "--total", "54"])
    assert j2["newly_done"] == [] and j2["already_done"] == ["robots"] and j2["count"] == 2, j2
    assert json.load(open(f, encoding="utf-8"))["done"]["robots"]["at"] == first
    # --plan 计算总关卡与百分比 + 计划外 id 拒绝
    planj = run_json("study_plan.py", ["--url", BASE])
    plan_file = os.path.join(TMP, "plan.json")
    json.dump(planj, open(plan_file, "w", encoding="utf-8"), ensure_ascii=False)
    j3 = run_json("study_progress.py", ["--file", f, "--plan", plan_file])
    assert j3["total"] == 54 and j3["percent"] == 3.7, j3
    bad = run_json("study_progress.py", ["--file", f, "--done", "not_a_level", "--plan", plan_file], expect=2)
    assert bad["ok"] is False and "不在学习计划" in bad["error"], bad
    bad2 = run_json("study_progress.py", ["--file", f, "--done", "BAD ID!"], expect=2)
    assert bad2["ok"] is False
    # undone / reset
    j4 = run_json("study_progress.py", ["--file", f, "--undone", "headers"])
    assert j4["removed"] == ["headers"] and j4["count"] == 1, j4
    j5 = run_json("study_progress.py", ["--file", f, "--reset"])
    assert j5["reset"] is True and j5["count"] == 0 and "robots" in j5["removed"], j5
    j6 = run_json("study_progress.py", ["--file", f])
    assert j6["count"] == 0
    # 坏进度文件 → 友好错误 rc2
    badf = os.path.join(TMP, "bad_progress.json")
    open(badf, "w", encoding="utf-8").write("{oops")
    jb = run_json("study_progress.py", ["--file", badf], expect=2)
    assert jb["ok"] is False and "JSON" in jb["error"]
    # 写文件失败（路径是不可写/非法父路径）→ 友好错误 rc2
    deep = os.path.join(TMP, "a" * 280, "p.json")
    jw = run_json("study_progress.py", ["--file", deep, "--done", "robots"], expect=2)
    assert jw["ok"] is False
    assert not os.path.exists(f + ".tmp"), "原子写不应残留 .tmp"


def test_guide_export_full_single_out_and_errors():
    j = run_json("guide_export.py", ["--url", BASE])
    assert j["ok"] is True and j["total"] == 54 and len(j["ids"]) == 54, j
    assert j["answer_count"] >= 54 and j["markdown_len"] > 10000
    md = j["markdown"]
    assert md.count("\n## ") == 54 and "### 知识点" in md and "### 分步思路" in md and "### 常见坑" in md
    for f in ("flag{s2_sql_boss_box}", "flag{robots_txt_is_easy}", "flag{hex_encode_is_easy}"):
        assert f in md, f
    # 单关
    js = run_json("guide_export.py", ["--url", BASE, "--id", "hex"])
    assert js["total"] == 1 and js["ids"] == ["hex"] and "flag{hex_encode_is_easy}" in js["markdown"]
    assert "知识点" in js["markdown"] and "常见坑" in js["markdown"]
    # 写文件
    outp = os.path.join(TMP, "guides.md")
    jo = run_json("guide_export.py", ["--url", BASE, "--out", outp])
    assert jo["saved_to"] == outp and os.path.getsize(outp) == jo["bytes"] and "markdown" not in jo
    # 坏 id / 坏 URL
    b1 = run_json("guide_export.py", ["--url", BASE, "--id", "nope"], expect=2)
    assert b1["ok"] is False and "没有这个关卡" in b1["error"]
    b2 = run_json("guide_export.py", ["--url", "http://127.0.0.1:1"], expect=2)
    assert b2["ok"] is False and b2["error"]


def test_study_quiz_deterministic_modes_and_errors():
    j1 = run_json("study_quiz.py", ["--url", BASE, "--count", "5", "--seed", "42"])
    j2 = run_json("study_quiz.py", ["--url", BASE, "--count", "5", "--seed", "42"])
    assert j1 == j2, "同 seed 必须完全可复现"
    assert j1["ok"] and j1["count"] == 5 and len(j1["cards"]) == 5
    assert j1["total_challenges"] == 54
    meta = json.loads(urllib.request.urlopen(BASE + "/challenges", timeout=5).read().decode("utf-8"))["challenges"]
    by = {c["id"]: c for c in meta}
    for i, c in enumerate(j1["cards"], 1):
        assert c["no"] == i and c["answer_id"] in by and c["answer_title"] == by[c["answer_id"]]["title"], c
        assert c["answer_path"] == by[c["answer_id"]]["path"] and c["question"] == by[c["answer_id"]]["story"], c
    assert "flag{" not in json.dumps(j1, ensure_ascii=False), "抽认卡不应泄露 flag"
    # hint 模式
    jh = run_json("study_quiz.py", ["--url", BASE, "--count", "3", "--seed", "7", "--mode", "hint"])
    assert jh["mode"] == "hint" and all(c["question"] == by[c["answer_id"]]["hint"] for c in jh["cards"]), jh
    # 全抽 54 关，无重复
    ja = run_json("study_quiz.py", ["--url", BASE, "--count", "54", "--seed", "1"])
    assert len({c["answer_id"] for c in ja["cards"]}) == 54
    # 边界/非法参数
    for args in (["--count", "0"], ["--count", "55"], ["--count", "x"], ["--mode", "bad"]):
        bad = run_json("study_quiz.py", ["--url", BASE] + args, expect=2)
        assert bad["ok"] is False, args
    b2 = run_json("study_quiz.py", ["--url", "http://127.0.0.1:1"], expect=2)
    assert b2["ok"] is False


def test_study_scripts_fuzz_no_traceback():
    scripts = ["study_plan.py", "study_progress.py", "guide_export.py", "study_quiz.py"]
    fuzz_args = [
        ["--help"],
        ["--json"],
        ["--url", "not-a-url", "--json"],
        ["--url", "http://127.0.0.1:1", "--json"],
        ["--count", "-1", "--json"],
        ["--seed", "x", "--mode", "??", "--json"],
        ["--file", os.path.join(TMP, "nope", "x.json"), "--json"],
        ["--out", os.path.join(TMP, "a" * 280, "x.md"), "--url", BASE, "--json"],
    ]
    for s in scripts:
        for args in fuzz_args:
            code, out, err = run_script(s, args, timeout=30)
            assert code in (0, 1, 2), (s, args, code)
            assert "Traceback (most recent call last):" not in err, (s, args, err[-300:])
            if "--json" in args and out.strip():
                # 参数被 argparse 拒绝时 stdout 为空是允许的；只要输出了内容且带 --json 就必须可解析 JSON
                try:
                    json.loads(out)
                except Exception:
                    raise AssertionError("JSON 模式输出不可解析: %s %r -> %r" % (s, args, out[:200]))


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn(); passed += 1; print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e)); print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        code = main()
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
    sys.exit(code)