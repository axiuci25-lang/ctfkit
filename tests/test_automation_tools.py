#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_automation_tools.py — 第 8 轮新方向 automation 首批 5 个脚本行为测试（pipeline / batch_targets / watch_files / run_report / schedule_plan）。"""
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r8-auto-")


def run(script, *args, timeout=180):
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0, timeout=180):
    code, out, err = run(script, *args, "--json", timeout=timeout)
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def tmp(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def test_auto_pipeline_runs_two_steps():
    j = run_json("automation/pipeline.py", "--steps", "ai_llm_top10_checklist --action list ; ai_prompt_injection_lab --mode suite")
    assert j["ok"] is True and j["passed"] == 2 and j["total"] == 2, j
    assert [s["tool"] for s in j["steps"]] == ["ai_llm_top10_checklist", "ai_prompt_injection_lab"], j["steps"]


def test_auto_pipeline_stops_and_keep_going():
    code, out, _ = run("automation/pipeline.py", "--steps", "no_such_tool_xyz ; ai_llm_top10_checklist --action list", "--json")
    assert code == 1
    j = json.loads(out)
    assert j["ok"] is False and len(j["steps"]) == 1 and j["steps"][0]["exit"] == -2, j
    j2 = run_json("automation/pipeline.py", "--steps", "no_such_tool_xyz ; ai_llm_top10_checklist --action list", "--keep-going", expect=1)
    assert len(j2["steps"]) == 2 and j2["passed"] == 1 and j2["total"] == 2, j2


def test_auto_batch_targets():
    a = tmp("batch/a.txt")
    b = tmp("batch/b.txt")
    open(a, "wb").write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
    open(b, "w", encoding="utf-8").write("hello text file")
    targets = "# comment\n%s\n%s\n" % (a, b)
    j = run_json("automation/batch_targets.py", "--tool", "misc_file_magic", "--targets", targets, "--args", "--file {target}")
    assert j["ok"] is True and j["total"] == 2 and j["ok_count"] == 2, j
    assert j["rows"][0]["exit"] == 0 and "a.txt" in j["rows"][0]["head"], j["rows"]
    # 不给 --args 时 target 作位置参数；reverse 工具应为 positional
    j2 = run_json("automation/batch_targets.py", "--tool", "magic_sniff", "--targets", targets)
    assert j2["total"] == 2 and all(r["exit"] == 0 for r in j2["rows"]), j2
    code, out, _ = run("automation/batch_targets.py", "--tool", "misc_file_magic", "--targets", "# only comment\n", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_auto_watch_files_detects_new_file():
    d = tmp("watch/inbox")
    os.makedirs(d, exist_ok=True)
    p = subprocess.Popen([sys.executable, os.path.join(SCRIPTS, "automation", "watch_files.py"),
                          "--dir", d, "--tool", "misc_file_magic", "--interval", "0.3", "--duration", "3", "--json"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", cwd=ROOT)
    time.sleep(0.8)
    open(os.path.join(d, "new_sample.txt"), "w", encoding="utf-8").write("hello watch")
    out, err = p.communicate(timeout=60)
    assert p.returncode == 0, (p.returncode, err[-300:])
    j = json.loads(out)
    assert j["count"] >= 1 and any(e["file"].endswith("new_sample.txt") and e["exit"] == 0 for e in j["events"]), j
    code, out2, _ = run("automation/watch_files.py", "--dir", tmp("watch/nope"), "--json")
    assert code == 2 and json.loads(out2)["ok"] is False


def test_auto_run_report():
    rd = tmp("runs/runs")
    r1 = os.path.join(rd, "run-100-1")
    r2 = os.path.join(rd, "run-200-2")
    os.makedirs(r1); os.makedirs(r2)
    json.dump({"run_id": "run-100-1", "tool_id": "misc_file_magic", "args": [], "exit_code": 0, "timed_out": False, "duration_ms": 120, "started_at": 1797480000000},
              open(os.path.join(r1, "meta.json"), "w", encoding="utf-8"), ensure_ascii=False)
    open(os.path.join(r1, "stdout.txt"), "w", encoding="utf-8").write("magic: ASCII text\n")
    json.dump({"run_id": "run-200-2", "tool_id": "flag_hunt", "args": [], "exit_code": 124, "timed_out": True, "duration_ms": 5000, "started_at": 1797480001000},
              open(os.path.join(r2, "meta.json"), "w", encoding="utf-8"), ensure_ascii=False)
    open(os.path.join(r2, "stdout.txt"), "w", encoding="utf-8").write("")
    j = run_json("automation/run_report.py", "--runs", rd)
    assert j["total"] == 2 and j["ok_count"] == 1 and j["timeout"] == 1, j
    out_md = tmp("runs/report.md")
    j2 = run_json("automation/run_report.py", "--runs", rd, "--out", out_md)
    md = open(out_md, encoding="utf-8").read()
    assert "运行报告" in md and "misc_file_magic" in md and "flag_hunt" in md, md[:200]
    assert os.path.isfile(out_md) and j2["ok"] is True


def test_auto_schedule_plan():
    j = run_json("automation/schedule_plan.py", "--command", "python x.py", "--every", "daily", "--at", "09:30")
    assert "/SC DAILY" in j["windows"] and "/ST 09:30" in j["windows"], j
    assert j["cron"].startswith("30 9 * * * python x.py"), j["cron"]
    j2 = run_json("automation/schedule_plan.py", "--command", "python x.py", "--every", "5min")
    assert "*/5 * * * *" in j2["cron"] and "/SC MINUTE /MO 5" in j2["windows"], j2
    j3 = run_json("automation/schedule_plan.py", "--command", "python x.py", "--every", "weekly", "--dow", "wed", "--at", "08:00")
    assert "/D WED" in j3["windows"] and j3["cron"].startswith("0 8 * * 3 "), j3
    code, out, _ = run("automation/schedule_plan.py", "--command", "x", "--every", "daily", "--at", "25:00", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_auto_scripts_help():
    for s in ("automation/pipeline.py", "automation/batch_targets.py", "automation/watch_files.py",
              "automation/run_report.py", "automation/schedule_plan.py"):
        code, out, err = run(s, "--help")
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, out[:80], err[:200])


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e))
            print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())