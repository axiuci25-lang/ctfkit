#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r38_verify_since_git.py — 第 38 轮（S3）：--since-git 变更驱动的隐式不变量。

覆盖：改靶场 → lab 整组；改脚本 → 源码反查对应测试；改测试 → 它自己；改 Kotlin → 只提示不硬塞；
找不到测试 → 回退 contract；无 git / 非仓库 / runner 异常 → 静默降级返回 []；映射结果顺序 ⊆ full；CLI 不崩。
"""
import importlib.util
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("ctfkit_verify", os.path.join(ROOT, "tools", "verify.py"))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
TMP = tempfile.mkdtemp(prefix="ctfkit-r38-")


def names(steps):
    return [s[0] for s in steps]


def test_map_lab_change_adds_all_lab_steps():
    steps, notes = V.map_changed_paths(["scripts/web/lab/vuln_lab.py"])
    got = names(steps)
    labs = [s[0] for s in V.PY_STEPS if "lab" in s[3]]
    assert labs and set(labs) <= set(got), (labs, got)
    assert any("靶场改动" in n for n in notes)
    # _lab_guides.py 同样触发
    steps2, _ = V.map_changed_paths(["scripts/web/lab/_lab_guides.py"])
    assert set(labs) <= set(names(steps2))


def test_map_script_change_finds_matching_tests():
    # pwn/libc_id.py → 工具 id pwn_libc_id 出现在 test_r35
    steps, _ = V.map_changed_paths(["scripts/pwn/libc_id.py"])
    assert "r35 Pwn 扩到 20 的 4 脚本（6）" in names(steps), names(steps)
    # 老脚本按相对路径反查
    steps2, _ = V.map_changed_paths(["scripts/crypto/lcg_crack.py"])
    assert steps2, "至少应映射到测试"
    assert all(s in V.PY_STEPS for s in steps2)
    # 未知脚本 → 回退 contract 并提示
    steps3, notes3 = V.map_changed_paths(["scripts/misc/definitely_not_a_real_tool_xyz.py"])
    assert set(names(steps3)) == {s[0] for s in V.PY_STEPS if "contract" in s[3]}, names(steps3)
    assert any("未找到" in n for n in notes3), notes3


def test_map_changed_test_selects_itself():
    steps, notes = V.map_changed_paths(["tests/test_r35_pwn_tools.py"])
    assert names(steps) == ["r35 Pwn 扩到 20 的 4 脚本（6）"], names(steps)
    assert any("改测试本身" in n for n in notes)
    steps2, _ = V.map_changed_paths(["tests/test_manifest.py"])
    assert "manifest 契约测试（9）" in names(steps2)


def test_manifest_and_kotlin_changes():
    steps, _ = V.map_changed_paths(["scripts/manifest.json"])
    assert set(names(steps)) == {s[0] for s in V.PY_STEPS if "contract" in s[3]}
    # Kotlin 改动不硬塞 Python 步骤，只给 --kotlin 提示
    steps2, notes2 = V.map_changed_paths(["src/main/kotlin/ctfkit/App.kt"])
    assert steps2 == []
    assert any("--kotlin" in n for n in notes2), notes2
    # verify.py 改动 → contract + 引用它的 r36/r37/r38
    steps3, _ = V.map_changed_paths(["tools/verify.py"])
    n3 = names(steps3)
    assert any("manifest 契约" in x for x in n3)
    assert any("r36" in x for x in n3) and any("r37" in x for x in n3)


def test_git_changed_paths_degrades_silently():
    # runner 抛异常（模拟没装 git）
    def boom():
        raise FileNotFoundError("git not found")
    assert V.git_changed_paths(ROOT, runner=boom) == []
    # 实际本机（可能没 git / 不是仓库）不抛异常
    r = V.git_changed_paths(ROOT)
    assert isinstance(r, list)
    # 解析 porcelain：修改、未跟踪、重命名、带引号路径
    fake = " M scripts/pwn/libc_id.py\n?? tests/new_test.py\nR  old/a.py -> scripts/web/lab/vuln_lab.py\n"
    got = V.git_changed_paths(ROOT, runner=lambda: fake)
    assert got == ["scripts/pwn/libc_id.py", "tests/new_test.py", "scripts/web/lab/vuln_lab.py"], got


def test_mapping_order_subset_and_cli():
    changed = ["scripts/web/lab/vuln_lab.py", "scripts/pwn/libc_id.py", "tests/test_manifest.py",
               "src/main/kotlin/ctfkit/App.kt", "scripts/misc/unknown_zzz.py"]
    steps, _ = V.map_changed_paths(changed)
    full = names(V.PY_STEPS)
    assert all(s[0] in full for s in steps)
    idx = [full.index(s[0]) for s in steps]
    assert idx == sorted(idx), "映射结果必须保持 PY_STEPS 声明顺序"
    # CLI：--since-git --tier smoke --no-save 能正常跑完且不写耗时
    env = dict(os.environ)
    tf = os.path.join(TMP, "t.json")
    env["CTFKIT_VERIFY_TIMINGS"] = tf
    p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "verify.py"), "--since-git", "--tier", "smoke", "--no-save"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, cwd=ROOT, env=env)
    assert p.returncode == 0, (p.returncode, p.stdout[-400:], p.stderr[-400:])
    assert "tier=smoke" in p.stdout
    assert not os.path.exists(tf), "--no-save 不应写耗时文件"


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