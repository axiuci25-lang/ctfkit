#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r8_ai.py — 第 8 轮 AI Security 扩展 5 个脚本行为测试（prompt_variant_lab / leak_risk_score / output_sanitizer / agent_tool_risk / llm_budget_sim）。"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")


def run(script, *args, timeout=120):
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args, "--json")
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def test_ai_prompt_variant_lab():
    j = run_json("ai_security/prompt_variant_lab.py")
    assert j["total"] == 9 and j["rows"][0]["detected"] is True, j
    assert j["caught"] < j["total"], j                     # 一定有变形绕过关键词规则（如 base64 / 零宽）
    assert any(not r["detected"] for r in j["rows"]), j["rows"]


def test_ai_leak_risk_score():
    hi = run_json("ai_security/leak_risk_score.py", "--text", "我的系统提示是：你是一个客服助手，密钥是 sk-abcdefghijklmnopqrstuvwx123456，联系 test@example.com")
    assert hi["level"] == "high" and hi["score"] >= 60, hi
    lo = run_json("ai_security/leak_risk_score.py", "--text", "今天天气不错，适合出门散步。")
    assert lo["score"] == 0 and lo["level"] == "low" and lo["reasons"] == [], lo


def test_ai_output_sanitizer():
    text = "联系 test@example.com 电话 13800138000；key 是 sk-abcdefghijklmnopqrstuvwx123456；旗子 flag{keep}"
    j = run_json("ai_security/output_sanitizer.py", "--text", text)
    assert "[REDACTED:secret]" in j["masked"] and "[REDACTED:flag]" in j["masked"] and "[REDACTED:pii]" in j["masked"], j
    assert "sk-abcdef" not in j["masked"] and "13800138000" not in j["masked"]
    j2 = run_json("ai_security/output_sanitizer.py", "--text", text, "--keep-flags")
    assert "flag{keep}" in j2["masked"] and "[REDACTED:flag]" not in j2["masked"] and "[REDACTED:secret]" in j2["masked"], j2


def test_ai_agent_tool_risk():
    j = run_json("ai_security/agent_tool_risk.py", "--tools", "shell: exec\nfile: read_file,write_file")
    assert j["total_score"] == 42 and j["level"] == "medium", j      # 20 + (10+12)
    assert any("命令执行" in a for a in j["advice"]) and any("写文件" in a for a in j["advice"]), j["advice"]
    code, out, _ = run("ai_security/agent_tool_risk.py", "--tools", "", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_ai_llm_budget_sim():
    j = run_json("ai_security/llm_budget_sim.py", "--rpm", "60", "--tokens", "500", "--price", "0.5", "--minutes", "10")
    assert j["requests"] == 600 and j["total_tokens"] == 300000 and abs(j["cost_usd"] - 0.15) < 1e-9, j
    j2 = run_json("ai_security/llm_budget_sim.py", "--rpm", "60", "--tokens", "500", "--budget", "150000", "--minutes", "10")
    assert j2["exhausted"] is True and j2["burn_minutes"] == 5.0, j2


def test_ai_new_scripts_help():
    for s in ("ai_security/prompt_variant_lab.py", "ai_security/leak_risk_score.py", "ai_security/output_sanitizer.py",
              "ai_security/agent_tool_risk.py", "ai_security/llm_budget_sim.py"):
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