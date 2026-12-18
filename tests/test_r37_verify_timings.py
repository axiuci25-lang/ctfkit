#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r37_verify_timings.py — 第 37 轮（S2）：校验耗时自适应（verify_timings.json）的隐式不变量。

覆盖：损坏文件容错（坏 JSON / 类型错 / 缺失 / 负数）、每步只留最近 3 次、中位数、fast 按预算贪心补齐、
heavy 永不进 fast、fast ⊆ full、--timings/--list 不执行步骤且 rc=0。
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("ctfkit_verify", os.path.join(ROOT, "tools", "verify.py"))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
TMP = tempfile.mkdtemp(prefix="ctfkit-r37-")


def names(steps):
    return [s[0] for s in steps]


def test_median():
    assert V.median([]) is None
    assert V.median([5]) == 5
    assert V.median([3, 1, 2]) == 2
    assert V.median([1, 2, 3, 4]) == 2.5


def test_load_timings_corrupt_falls_back_to_empty():
    """设计稿不变量 5：缺失 / 坏 JSON / 字段类型不对 / 空文件 都不抛异常，返回空表（回退静态标签）。"""
    cases = {
        "missing.json": None,
        "empty.json": "",
        "bad.json": "{not json",
        "list.json": "[1,2,3]",
        "steps_str.json": '{"steps": "oops"}',
        "vals_str.json": '{"steps": {"manifest 契约测试（9）": "3.2"}}',
        "vals_mixed.json": '{"steps": {"manifest 契约测试（9）": [1.0, "x", -5, null, 2.0]}}',
    }
    for fn, content in cases.items():
        p = os.path.join(TMP, fn)
        if content is not None:
            open(p, "w", encoding="utf-8").write(content)
        t = V.load_timings(p)
        assert isinstance(t, dict), (fn, t)
    # 混合列表只保留合法非负数
    t = V.load_timings(os.path.join(TMP, "vals_mixed.json"))
    assert t == {"manifest 契约测试（9）": [1.0, 2.0]}, t


def test_record_keeps_last_three_and_prunes():
    p = os.path.join(TMP, "timings_record.json")
    live = V.PY_STEPS[0][0]
    for i in range(5):
        V.record_timings({live: float(i), "已删除的老步骤": 1.0}, p)
    raw = json.load(open(p, encoding="utf-8"))
    assert raw["steps"][live] == [2.0, 3.0, 4.0], raw["steps"][live]
    assert "已删除的老步骤" not in raw["steps"], raw["steps"]
    assert not os.path.exists(p + ".tmp"), "临时文件不应残留"
    assert "updated" in raw and raw["keep"] == 3


def test_adaptive_fast_budget_and_heavy():
    """fast 在静态集合外按耗时升序贪心装入，不超预算；heavy 永不进。"""
    fake = []
    for i in range(6):
        fake.append(("s%d" % i, ["x%d.py" % i], 10, {"default"}))
    fake.append(("contract", ["c.py"], 10, {"contract"}))
    fake.append(("lab1", ["l.py"], 10, {"lab"}))
    fake.append(("heavy1", ["tests/test_r24_invariants.py"], 10, {"heavy"}))
    timings = {"contract": [1.0], "lab1": [2.0], "s0": [5.0], "s1": [4.0], "s2": [50.0], "heavy1": [0.1]}
    fast = names(V.select_steps("fast", steps=fake, timings=timings, budget=10.0))
    # 静态 = contract+lab1（3s），剩余 7s：先装 s1(4s) 再装 s0(5s) 超预算 → 跳过？ 4+5=9>7，只装 s1
    assert "contract" in fast and "lab1" in fast and "heavy1" not in fast
    assert "s1" in fast and "s0" not in fast, fast
    # 预算放大后 s2 也能进
    fast2 = names(V.select_steps("fast", steps=fake, timings=timings, budget=70.0))
    assert {"s0", "s1", "s2"} <= set(fast2) and "heavy1" not in fast2
    # 无耗时数据 → 退回静态集合
    base = names(V.select_steps("fast", steps=fake, timings={}))
    assert base == ["contract", "lab1"], base


def test_fast_subset_full_with_timings():
    fake_t = {s[0]: [1.0] for s in V.PY_STEPS}
    full = names(V.select_steps("full", timings=fake_t))
    fast = names(V.select_steps("fast", timings=fake_t))
    smoke = names(V.select_steps("smoke", timings=fake_t))
    assert set(smoke) <= set(fast) <= set(full)
    assert len(full) == len(V.PY_STEPS)


def test_cli_timings_and_list_do_not_execute():
    env = dict(os.environ)
    env["CTFKIT_VERIFY_TIMINGS"] = os.path.join(TMP, "cli_timings.json")
    open(env["CTFKIT_VERIFY_TIMINGS"], "w", encoding="utf-8").write('{"steps": {"manifest 契约测试（9）": [0.4]}}')
    for args in (["--timings"], ["--list", "--tier", "fast"]):
        p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "verify.py")] + args,
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, cwd=ROOT, env=env)
        assert p.returncode == 0, (args, p.returncode, p.stdout[-300:], p.stderr[-300:])
        assert "manifest 契约测试" in p.stdout, (args, p.stdout[-300:])
        assert "[PASS]" not in p.stdout, "只读命令不应执行任何步骤"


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