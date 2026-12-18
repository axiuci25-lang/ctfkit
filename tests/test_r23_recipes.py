#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r23_recipes.py — 第 23 轮新增 2 个一键配方（共 21 个）的列表与真实执行测试：
mobile_apk_triage / blockchain_tx_triage。"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TESTS = os.path.join(ROOT, "tests")
TMP = tempfile.mkdtemp(prefix="ctfkit-r23-recipes-")
sys.path.insert(0, TESTS)
sys.path.insert(0, os.path.join(SCRIPTS, "blockchain"))


def run(script, *args, with_json=True, timeout=180):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-500:], err[-300:])
    return json.loads(out)


def test_recipe_list_has_21_with_r23():
    j = run_json("automation/recipe_list.py")
    assert j["ok"] and j["count"] == 23 and j["bad"] == [], (j["count"], j["bad"])
    byname = {r["name"]: r for r in j["recipes"]}
    assert "mobile_apk_triage" in byname and "blockchain_tx_triage" in byname, sorted(byname)
    assert byname["mobile_apk_triage"]["category"] == "mobile" and byname["mobile_apk_triage"]["steps"] == 4, byname["mobile_apk_triage"]
    assert byname["blockchain_tx_triage"]["category"] == "blockchain" and byname["blockchain_tx_triage"]["steps"] == 3, byname["blockchain_tx_triage"]
    manifest_ids = {t["id"] for t in json.load(open(os.path.join(SCRIPTS, "manifest.json"), encoding="utf-8"))["tools"]}
    for r in j["recipes"]:
        for tool in r.get("tools") or []:
            assert tool in manifest_ids, (r["name"], tool)


def test_recipe_mobile_apk_triage():
    import test_r22_mobile_tools as t22
    apk, _dex = t22.make_apk()
    j = run_json("automation/recipe_run.py", "--recipe", "mobile_apk_triage", "--vars", "file=%s" % apk)
    assert j["ok"] is True and j["total"] == 4 and j["passed"] == 4, j
    assert [s["tool"] for s in j["steps"]] == ["mob_apk_parts", "mob_manifest_scan", "mob_dex_strings", "mob_cert_scan"], j["steps"]
    # 缺文件 → 不应通过（recipe_run 有失败步骤时退出码 1）
    code, out, err = run("automation/recipe_run.py", "--recipe", "mobile_apk_triage", "--vars", "file=%s" % os.path.join(TMP, "nope.apk"))
    jbad = json.loads(out)
    assert code == 1 and jbad["ok"] is False and jbad["passed"] == 0, jbad


def test_recipe_blockchain_tx_triage():
    import bc_rlp

    def rlp_int(n):
        return b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")

    to = bytes.fromhex("00112233445566778899aabbccddeeff00112233")
    data = bytes.fromhex("a9059cbb") + (10).to_bytes(32, "big") + (0xdead).to_bytes(32, "big")
    raw = bc_rlp.rlp_encode([rlp_int(1), rlp_int(20000000000), rlp_int(21000), to, rlp_int(10 ** 15), data, rlp_int(37), rlp_int(1), rlp_int(2)])
    j = run_json("automation/recipe_run.py", "--recipe", "blockchain_tx_triage", "--vars", "raw=0x%s; selector=0xa9059cbb" % raw.hex())
    assert j["ok"] is True and j["total"] == 3 and j["passed"] == 3, j
    assert [s["tool"] for s in j["steps"]] == ["bc_tx_decode", "bc_selector_id", "bc_keccak"], j["steps"]
    # 未知选择器也能跑完（selector_id 返回 ok:true known:false）
    j2 = run_json("automation/recipe_run.py", "--recipe", "blockchain_tx_triage", "--vars", "raw=0x%s; selector=0xdeadbeef" % raw.hex())
    assert j2["ok"] is True and j2["passed"] == 3, j2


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
    sys.exit(main())