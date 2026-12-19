#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r49_selfcheck_audit.py — 第 49 轮（v1.13.2，补丁版）：自动化自检审计 + 回归不变量。

覆盖：
  * `python tools/verify.py --audit --json`：退出码 0、ok=true、steps/suites/cases 与 PY_STEPS 实际一致、issues 为空；
  * 登记表结构不变量：步骤名唯一、文件存在且不重复登记、全部 tests/test_*.py 被覆盖（仅 2 个遗留副本豁免）、标签/超时合法；
  * 标签条数 == AST 统计的 test_* 函数数；总条数/总套数与 Data.kt LabMeta 常量、真实数量完全一致（71 套 / 499 条）；
  * 打包镜像不变量：scripts/ 下 manifest / academy / 靶场三文件与 packaging/resources/scripts/ 字节一致；
  * 反例测试：给 PY_STEPS 注入缺失文件/重复步骤名/标签条数错误时 audit_repo 必须报出对应 issue（防审计永远返回 OK）。
"""
import ast
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERIFY = os.path.join(ROOT, "tools", "verify.py")
DATA_KT = os.path.join(ROOT, "src", "main", "kotlin", "ctfkit", "Data.kt")


def _load_verify():
    spec = importlib.util.spec_from_file_location("ctfkit_verify_audit", VERIFY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ast_count(path):
    tree = ast.parse(open(path, encoding="utf-8").read())
    return sum(1 for n in tree.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_"))


def _labmeta():
    txt = open(DATA_KT, encoding="utf-8").read()
    m = re.search(r"object LabMeta\s*\{(.*?)\}", txt, re.S)
    assert m, "Data.kt 缺少 LabMeta"
    return {k: int(v) for k, v in re.findall(r"const val (\w+) = (\d+)", m.group(1))}


def test_audit_cli_clean():
    p = subprocess.run([sys.executable, VERIFY, "--audit", "--json"], cwd=ROOT, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=60)
    assert p.returncode == 0, p.stdout + p.stderr
    rep = json.loads(p.stdout)
    assert rep["ok"] is True and rep["issues"] == [], rep
    assert rep["steps"] == 72 and rep["test_suites"] == 71 and rep["test_cases"] == 499, rep
    assert rep["legacy_ignored"] == ["tests/test_extra_tools.py", "tests/test_round8.py"], rep
    assert any("遗留副本" in w for w in rep["warnings"]), rep


def test_registry_structure_invariants():
    V = _load_verify()
    names, files = [], []
    for name, rel_args, timeout, tags in V.PY_STEPS:
        names.append(name)
        assert timeout > 0, name
        assert tags and tags <= {"contract", "default", "lab", "heavy"}, (name, tags)
        assert rel_args, name
        for rel in rel_args:
            assert os.path.isfile(os.path.join(ROOT, rel)), rel
            files.append(rel)
    assert len(names) == len(set(names)) == len(V.PY_STEPS), "步骤名必须唯一"
    assert len(files) == len(set(files)), "测试文件不得重复登记"
    all_tests = {"tests/" + f for f in os.listdir(os.path.join(ROOT, "tests")) if f.startswith("test_") and f.endswith(".py")}
    orphan = sorted(all_tests - set(files))
    assert orphan == sorted(V.LEGACY_TEST_FILES), orphan


def test_labels_and_labmeta_match_actual_counts():
    V = _load_verify()
    suites, cases = 0, 0
    for name, rel_args, _timeout, _tags in V.PY_STEPS:
        counts = [_ast_count(os.path.join(ROOT, rel)) for rel in rel_args if rel.endswith(".py")]
        step_cases = sum(c for c in counts if c > 0)
        if step_cases == 0:
            continue
        suites += 1
        cases += step_cases
        m = re.search(r"（(\d+)）\s*$", name)
        assert m and int(m.group(1)) == step_cases, (name, step_cases)
    assert (suites, cases) == (71, 499), (suites, cases)
    lm = _labmeta()
    assert (lm["TEST_SUITES"], lm["TEST_CASES"]) == (suites, cases), lm
    assert (lm["LEVELS"], lm["FLAGS"], lm["GUIDES"], lm["ACADEMY_TOTAL"]) == (54, 53, 54, 36), lm


def test_packaging_mirrors_are_byte_identical():
    V = _load_verify()
    assert len(V.MIRROR_PAIRS) >= 5
    for rel_a, rel_b in V.MIRROR_PAIRS:
        a = open(os.path.join(ROOT, rel_a), "rb").read()
        b = open(os.path.join(ROOT, rel_b), "rb").read()
        assert a == b, "打包镜像不同步：%s ↔ %s" % (rel_a, rel_b)
    academy = json.loads(open(os.path.join(ROOT, "scripts", "academy", "academy.json"), encoding="utf-8").read())
    assert len(academy["directions"]) == 6 and all(d["status"] == "ready" for d in academy["directions"])
    assert sum(len(d["steps"]) for d in academy["directions"]) == 36 and len(academy["arena"]) == 20


def test_audit_detects_injected_drift():
    V = _load_verify()
    orig = list(V.PY_STEPS)
    try:
        V.PY_STEPS.append(("伪造坏步骤（1）", ["tests/__no_such_test__.py"], 10, {"default"}))
        rep = V.audit_repo()
        assert rep["ok"] is False and any("不存在" in x for x in rep["issues"]), rep
        V.PY_STEPS[:] = orig
        V.PY_STEPS.append(("manifest 契约测试（9）", ["tests/test_manifest.py"], 120, {"contract"}))
        rep2 = V.audit_repo()
        assert rep2["ok"] is False and any("重复步骤名" in x or "重复登记" in x for x in rep2["issues"]), rep2
        V.PY_STEPS[:] = orig
        V.PY_STEPS.append(("伪标签测试（999）", ["tests/test_r47_ui_polish.py"], 120, {"default"}))
        rep3 = V.audit_repo()
        assert rep3["ok"] is False and any("标签条数不符" in x for x in rep3["issues"]), rep3
    finally:
        V.PY_STEPS[:] = orig
    assert V.audit_repo()["ok"] is True


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn(); passed += 1; print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e)); print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())