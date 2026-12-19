#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r36_verify_tiers.py — 第 36 轮：校验分层（smoke / fast / full）的隐式不变量。

只 import verify 模块做集合比较，不跑子进程；分层若破坏「子集性」，这里立刻红。
"""
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("ctfkit_verify", os.path.join(ROOT, "tools", "verify.py"))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)


def names(steps):
    return [s[0] for s in steps]


def test_step_shape():
    """每条步骤都是 (name, args, timeout, tags) 四元组，tags 非空且都在允许集合内。"""
    assert len(V.PY_STEPS) == 70, len(V.PY_STEPS)
    allowed = {"contract", "lab", "heavy", "default"}
    for s in V.PY_STEPS:
        assert len(s) == 4, s
        name, args, timeout, tags = s
        assert isinstance(name, str) and name
        assert isinstance(args, list) and args and all(isinstance(x, str) for x in args)
        assert isinstance(timeout, int) and 0 < timeout <= 1800, s
        assert isinstance(tags, set) and tags and tags <= allowed, s


def test_subset_smoke_fast_full():
    """smoke ⊆ fast ⊆ full，且 full 就是全部步骤。"""
    full = names(V.select_steps("full"))
    fast = names(V.select_steps("fast"))
    smoke = names(V.select_steps("smoke"))
    assert len(full) == 70 and len(set(full)) == 70
    assert set(smoke) <= set(fast) <= set(full), (len(smoke), len(fast), len(full))
    assert set(smoke) < set(fast) < set(full), "档位必须有真实差别"


def test_contract_in_smoke():
    """manifest 契约与 compileall 必须在 smoke：它们是所有数字断言的源头。"""
    smoke = " ".join(names(V.select_steps("smoke")))
    assert "manifest 契约" in smoke
    assert "compileall" in smoke
    assert len(V.select_steps("smoke")) == 2


def test_heavy_never_in_fast():
    """heavy（test_r24 的 768 次子进程）永进 fast。"""
    heavy = [s[0] for s in V.PY_STEPS if "heavy" in s[3]]
    assert heavy, "至少应有一个 heavy 步骤"
    fast = names(V.select_steps("fast"))
    for h in heavy:
        assert h not in fast, h


def test_same_command_across_tiers():
    """同一步在 fast/full 下传给执行器的命令必须完全相同（防止给 fast 偷换断言）。"""
    by_full = {s[0]: (tuple(s[1]), s[2]) for s in V.select_steps("full")}
    for tier in ("smoke", "fast"):
        for s in V.select_steps(tier):
            assert (tuple(s[1]), s[2]) == by_full[s[0]], (tier, s[0])


def test_fast_covers_recent_rounds_and_lab():
    """fast 必须覆盖最近两轮新增测试，以及靶场组（互相耦合，拆开会误判）。"""
    fast = names(V.select_steps("fast"))
    rounds = sorted({r for r in (V._round_of(os.path.basename(s[1][0])) for s in V.PY_STEPS) if r})
    newest_rounds = rounds[-2:] if len(rounds) >= 2 else rounds
    for r in newest_rounds:
        assert any(V._round_of(os.path.basename(s[1][0])) == r for s in V.PY_STEPS if s[0] in fast), r
    assert any("靶场" in n for n in fast)


def test_default_is_full():
    """默认档位不缩水：CLI 不传 --tier 时等于 full。"""
    import argparse  # noqa: F401
    src = open(os.path.join(ROOT, "tools", "verify.py"), encoding="utf-8").read()
    assert 'default="full"' in src


def test_unknown_tier_rejected():
    """非法档位必须报错而不是静默全跑。"""
    try:
        V.select_steps("superfast")
    except Exception:
        return
    raise AssertionError("select_steps 对未知档位没有报错")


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