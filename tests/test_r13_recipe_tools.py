#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r13_recipe_tools.py — 第 13 轮「一键做题」recipe 模板：recipe_list / recipe_run + recipes/*.json 行为测试。"""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r13-")


def run(script, *args, timeout=180, with_json=True):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0, timeout=180):
    code, out, err = run(script, *args, timeout=timeout)
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def tmp(name, content=None):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    if content is not None:
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
    return p


def b64u(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def make_jwt(secret="secret"):
    h = b64u(b'{"alg":"HS256","typ":"JWT"}')
    p = b64u(b'{"sub":"1","role":"admin"}')
    sig = b64u(hmac.new(secret.encode(), (h + "." + p).encode(), hashlib.sha256).digest())
    return h + "." + p + "." + sig


def test_r13_recipe_list():
    j = run_json("automation/recipe_list.py")
    assert j["ok"] is True and j["count"] >= 6, j
    names = [r["name"] for r in j["recipes"]]
    for want in ("misc_file_triage", "pwn_elf_triage", "crypto_auto_decode", "web_jwt_triage", "web_site_headers", "reverse_python_bytecode"):
        assert want in names, (want, names)
    misc = [r for r in j["recipes"] if r["name"] == "misc_file_triage"][0]
    assert misc["category"] == "misc" and misc["vars"] == ["file"] and misc["steps"] == 2, misc
    assert "未知文件" in misc["title"], misc
    assert all(r["steps"] > 0 and r["vars"] for r in j["recipes"]), j["recipes"]
    code, out, _ = run("automation/recipe_list.py", "--dir", tmp("nodir/x"))
    assert code == 2


def test_r13_recipe_run_misc_with_windows_path():
    sample = tmp("samples/note.txt", "hello recipe flag{recipe_ok} padding padding padding")
    j = run_json("automation/recipe_run.py", "--recipe", "misc_file_triage", "--vars", "file=%s" % sample)
    assert j["ok"] is True and j["recipe"] == "misc_file_triage" and j["total"] == 2 and j["passed"] == 2, j
    assert [s["tool"] for s in j["steps"]] == ["misc_file_magic", "misc_strings_entropy"], j["steps"]
    assert all(s["exit"] == 0 and s["head"] for s in j["steps"]), j["steps"]
    assert j["notes"], j


def test_r13_recipe_run_crypto_and_jwt():
    j = run_json("automation/recipe_run.py", "--recipe", "crypto_auto_decode", "--vars", "text=ZmxhZ3tyZWNpcGV9")
    assert j["ok"] is True and j["passed"] == 2, j
    tok = make_jwt("secret")
    j2 = run_json("automation/recipe_run.py", "--recipe", "web_jwt_triage", "--vars", "token=%s" % tok)
    assert j2["ok"] is True and j2["passed"] == 2, j2
    assert [s["tool"] for s in j2["steps"]] == ["web_jwt_attack", "web_jwt_attack"], j2["steps"]


def test_r13_recipe_missing_vars_and_unknown():
    code, out, _ = run("automation/recipe_run.py", "--recipe", "misc_file_triage")
    j = json.loads(out)
    assert code == 2 and j["ok"] is False and j["missing"] == ["file"] and "缺少变量" in j["error"], j
    code, out, _ = run("automation/recipe_run.py", "--recipe", "no_such_recipe_xyz")
    assert code == 2 and json.loads(out)["ok"] is False


def test_r13_recipe_custom_path_and_bad_tool():
    good = tmp("custom/one_step.json", json.dumps({"name": "one_step", "title": "单步", "steps": ["ai_llm_top10_checklist --action list"]}))
    j = run_json("automation/recipe_run.py", "--recipe", good)
    assert j["ok"] is True and j["total"] == 1 and j["steps"][0]["exit"] == 0, j
    bad = tmp("custom/bad_tool.json", json.dumps({"name": "bad_tool", "steps": ["no_such_tool_zz --x 1"]}))
    code, out, _ = run("automation/recipe_run.py", "--recipe", bad)
    j2 = json.loads(out)
    assert code == 1 and j2["ok"] is False and j2["steps"][0]["exit"] == -2, j2


def test_r13_scripts_help():
    for s in ("recipe_list", "recipe_run"):
        code, out, err = run("automation/%s.py" % s, "--help", with_json=False)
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