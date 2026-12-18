#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_automation3_tools.py — 第 10 轮 automation 扩充 5 个脚本 + triage 增强的行为测试。
覆盖：batch_rename / pack_artifacts / log_scan / table_export / win_notify / triage(--runs 抓 stdout 线索、--file 读题面)
"""
import json
import os
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-auto3-")


def run(script, *args, timeout=120, as_json=True):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if as_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0, timeout=120):
    code, out, err = run(script, *args, timeout=timeout)
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def tmp(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def mkfile(path, text="x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def test_auto3_batch_rename_plan_apply_and_conflict():
    d = os.path.join(TMP, "ren1"); os.makedirs(d)
    for n in ("a.txt", "b.txt", "c d.txt"):
        mkfile(os.path.join(d, n))
    j = run_json("automation/batch_rename.py", "--dir", d, "--find", " ", "--replace", "_", "--prefix", "p_")
    assert j["ok"] is True and j["applied"] is False and j["total"] == 3 and len(j["planned"]) == 3, j
    pairs = {p["old"]: p["new"] for p in j["planned"]}
    assert pairs["c d.txt"] == "p_c_d.txt" and pairs["a.txt"] == "p_a.txt", pairs
    assert os.path.exists(os.path.join(d, "a.txt")) and not os.path.exists(os.path.join(d, "p_a.txt")), "dry-run 不应改文件"
    j2 = run_json("automation/batch_rename.py", "--dir", d, "--find", " ", "--replace", "_", "--prefix", "p_", "--apply")
    assert j2["applied"] is True and j2["renamed"] == 3, j2
    assert sorted(os.listdir(d)) == ["p_a.txt", "p_b.txt", "p_c_d.txt"], os.listdir(d)
    # --number 编号（按原名排序，保留各自扩展名）
    d2 = os.path.join(TMP, "ren2"); os.makedirs(d2)
    mkfile(os.path.join(d2, "z.txt")); mkfile(os.path.join(d2, "m.log"))
    j3 = run_json("automation/batch_rename.py", "--dir", d2, "--number", "--prefix", "f", "--apply")
    assert sorted(os.listdir(d2)) == ["f001.log", "f002.txt"], j3
    # 冲突：目标名已存在 → 进 conflicts 不改
    d3 = os.path.join(TMP, "ren3"); os.makedirs(d3)
    mkfile(os.path.join(d3, "a.txt")); mkfile(os.path.join(d3, "p_a.txt"))
    j4 = run_json("automation/batch_rename.py", "--dir", d3, "--prefix", "p_", "--apply")
    assert any(c["old"] == "a.txt" for c in j4["conflicts"]), j4
    assert os.path.exists(os.path.join(d3, "a.txt")), "冲突项不应被改名"
    code, out, _ = run("automation/batch_rename.py", "--dir", os.path.join(TMP, "no_such_dir"))
    assert code == 2 and json.loads(out)["ok"] is False


def test_auto3_pack_artifacts():
    src = os.path.join(TMP, "pk", "samples"); os.makedirs(os.path.join(src, "sub"))
    mkfile(os.path.join(src, "a.json"), '{"k":1}')
    mkfile(os.path.join(src, "sub", "b.txt"), "hello")
    mkfile(os.path.join(src, "c.log"), "log")
    out1 = os.path.join(TMP, "pk", "dist", "out1.zip")
    j = run_json("automation/pack_artifacts.py", "--src", src, "--out", out1, "--include", "*.json;*.txt")
    assert j["ok"] is True and j["files"] == 2 and os.path.isfile(out1), j
    with zipfile.ZipFile(out1) as z:
        names = z.namelist()
    assert sorted(names) == ["samples/a.json", "samples/sub/b.txt"], names
    out2 = os.path.join(TMP, "pk", "dist", "out2.zip")
    j2 = run_json("automation/pack_artifacts.py", "--src", src, "--out", out2)
    assert j2["files"] == 3 and j2["bytes_in"] == j["bytes_in"] + 3, j2
    code, out, _ = run("automation/pack_artifacts.py", "--src", src, "--out", out2, "--max-mb", "0.000001")
    assert code == 2 and json.loads(out)["ok"] is False
    code, out, _ = run("automation/pack_artifacts.py", "--src", os.path.join(TMP, "pk", "nope"), "--out", out2)
    assert code == 2


def test_auto3_log_scan():
    lg = mkfile(tmp("logs/app.log"), "INFO boot\nERROR disk full\nflag{log_hit}\nwarn slow\nINFO done\n")
    j = run_json("automation/log_scan.py", "--file", lg)
    assert j["ok"] is True and j["scanned_lines"] == 5 and j["match_count"] == 3, j
    assert [m["line"] for m in j["matches"]] == [2, 3, 4], j["matches"]
    j2 = run_json("automation/log_scan.py", "--file", lg, "--tail", "2")
    assert j2["scanned_lines"] == 2 and [m["line"] for m in j2["matches"]] == [4], j2
    j3 = run_json("automation/log_scan.py", "--file", lg, "--pattern", "ERROR|flag", "--context", "1")
    assert [m["line"] for m in j3["matches"]] == [2, 3], j3
    assert len(j3["matches"][0]["context"]) == 2, j3["matches"][0]
    code, out, _ = run("automation/log_scan.py", "--file", lg, "--pattern", "(")
    assert code == 2 and json.loads(out)["ok"] is False


def test_auto3_table_export():
    rd = os.path.join(TMP, "runs"); os.makedirs(os.path.join(rd, "run-1")); os.makedirs(os.path.join(rd, "run-2"))
    json.dump({"run_id": "run-1", "tool_id": "misc_file_magic", "exit_code": 0, "timed_out": False, "duration_ms": 12, "started_at": 1797480000000},
              open(os.path.join(rd, "run-1", "meta.json"), "w", encoding="utf-8"))
    open(os.path.join(rd, "run-1", "stdout.txt"), "w", encoding="utf-8").write("kind=png\n")
    json.dump({"run_id": "run-2", "tool_id": "flag_hunt", "exit_code": 1, "timed_out": False, "duration_ms": 34, "started_at": 1797480001000},
              open(os.path.join(rd, "run-2", "meta.json"), "w", encoding="utf-8"))
    out_csv = tmp("tbl/report.csv")
    j = run_json("automation/table_export.py", "--runs", rd, "--out", out_csv)
    assert j["ok"] is True and j["format"] == "csv" and j["total"] == 2, j
    csv_text = open(out_csv, encoding="utf-8").read()
    assert csv_text.splitlines()[0].startswith("run_id,tool_id,category,status,exit_code"), csv_text[:120]
    assert "misc_file_magic,misc,ok" in csv_text and "flag_hunt,web,fail" in csv_text, csv_text
    code, out, _ = run("automation/table_export.py", "--runs", rd, "--format", "markdown", as_json=False)
    assert code == 0 and "| run_id | tool_id | category | status |" in out and "kind=png" in out, out[:200]
    code, out, _ = run("automation/table_export.py", "--runs", os.path.join(TMP, "runs_nope"))
    assert code == 2


def test_auto3_win_notify():
    j = run_json("automation/win_notify.py", "--text", "done", "--beep")
    assert j["ok"] is True and j["beeped"] is True and j["box_shown"] is False, j
    code, out, _ = run("automation/win_notify.py", "--text", "done", as_json=False)
    assert code == 0 and "[提醒] done" in out, out


def test_auto3_triage_runs_clues_and_file():
    rd = os.path.join(TMP, "triage_runs")
    os.makedirs(os.path.join(rd, "run-a")); os.makedirs(os.path.join(rd, "run-b"))
    json.dump({"run_id": "run-a", "tool_id": "misc_file_magic"}, open(os.path.join(rd, "run-a", "meta.json"), "w", encoding="utf-8"))
    open(os.path.join(rd, "run-a", "stdout.txt"), "w", encoding="utf-8").write("rsa n e 密文 base64 编码 输出\n")
    json.dump({"run_id": "run-b", "tool_id": "flag_hunt"}, open(os.path.join(rd, "run-b", "meta.json"), "w", encoding="utf-8"))
    j = run_json("automation/triage.py", "--runs", rd)
    assert j["mode"] == "runs" and j["by_category"] == {"misc": 1, "web": 1}, j
    assert j["stdout_category"] == "crypto" and "rsa" in j["stdout_evidence"] and j["stdout_scores"].get("crypto", 0) > 0, j
    prob = mkfile(tmp("triage/prob.txt"), "给了一个 elf 反汇编 upx 壳 crackme")
    j2 = run_json("automation/triage.py", "--file", prob)
    assert j2["category"] == "reverse" and "elf" in j2["evidence"], j2


def test_auto3_scripts_help():
    for s in ("batch_rename", "pack_artifacts", "log_scan", "table_export", "win_notify"):
        code, out, err = run("automation/%s.py" % s, "--help", as_json=False)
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