#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r47_ui_polish.py — 第 47 轮（v1.13.1，补丁版）：GUI 打磨 + 文案口径 / 版本同步不变量。

把 v1.13.0 遗留的 UI 旧口径 bug 固化为回归测试：
  * Kotlin UI 源码不得再出现旧口径硬编码（44 关 / 43 颗 / 43f / 43 FLAGS / 68 套 486 / 规划中 / 下一批 / 24 步）；
  * 版本号在所有落点同步（manifest / packaging manifest / gradle / build_manifest / Data fallback / 侧栏 / 关于页 / T07 断言）；
  * LabMeta 常量与题解数据真实数量一致（54 关 / 53 唯一 flag / 54 题解 / 36 学院步）；
  * 工作台与关于页必须走 LabMeta 常量而非裸数字。
"""
import ast
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KOTLIN = os.path.join(ROOT, "src", "main", "kotlin", "ctfkit")
TOOLS = os.path.join(ROOT, "tools")


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _ui():
    return {n: _read(os.path.join(KOTLIN, n)) for n in ["Academy.kt", "App.kt", "Pages.kt", "Design.kt", "Data.kt"]}


def test_ui_no_stale_literals():
    forbidden = [
        "44 关", "44关", "/ 43", "/43", "43f", "43 FLAGS", "43 颗", "44 份", "68 套", "486",
        "规划中", "下一批", "四个方向", "1 / 24", "/ 24 步", "academyTotal: Int = 24",
    ]
    for name, text in _ui().items():
        hits = [s for s in forbidden if s in text]
        assert not hits, "%s 仍有旧口径/过期文案：%r" % (name, hits)


def test_version_sync():
    m = json.loads(_read(os.path.join(ROOT, "scripts", "manifest.json")))["app"]["version"]
    pkg = json.loads(_read(os.path.join(ROOT, "packaging", "resources", "scripts", "manifest.json")))["app"]["version"]
    gradle = re.search(r'packageVersion\s*=\s*"([^"]+)"', _read(os.path.join(ROOT, "build.gradle.kts"))).group(1)
    bm = re.search(r'"version":\s*"([^"]+)"', _read(os.path.join(TOOLS, "build_manifest.py"))).group(1)
    ui = _ui()
    data_fb = re.search(r'appVersion = app\["version"\]\.str\(\) \?: "([^"]+)"', ui["Data.kt"]).group(1)
    sidebar_v = re.search(r'version = "v([^"]+)"', ui["App.kt"]).group(1)
    about_v = re.search(r'BasicText\("v([0-9.]+) · 作者', ui["Pages.kt"]).group(1)
    t07 = re.search(r'm\.appVersion == "([^"]+)"', _read(os.path.join(KOTLIN, "T07SelfTest.kt"))).group(1)
    assert re.match(r"^\d+\.\d+\.\d+$", m), m
    versions = {"manifest": m, "packaging": pkg, "gradle": gradle, "build_manifest": bm, "data_fallback": data_fb,
                "sidebar": sidebar_v, "about": about_v, "t07": t07}
    assert len(set(versions.values())) == 1, versions
    assert m == "1.13.4", versions


def test_lab_meta_matches_guides():
    data = _read(os.path.join(KOTLIN, "Data.kt"))
    block = data[data.index("object LabMeta"):]
    consts = {k: int(v) for k, v in re.findall(r"const val (\w+) = (\d+)", block)[:6]}
    tree = ast.parse(_read(os.path.join(ROOT, "scripts", "web", "lab", "_lab_guides.py")))
    guides, owners = None, None
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id == "GUIDES" and isinstance(node.value, ast.Dict):
                guides = len(node.value.keys)
            elif node.targets[0].id == "FLAG_OWNERS":
                owners = ast.literal_eval(node.value)
    assert guides is not None and owners is not None
    academy = json.loads(_read(os.path.join(ROOT, "scripts", "academy", "academy.json")))
    ready_steps = sum(len(d.get("steps", [])) for d in academy["directions"] if d.get("status") == "ready")
    assert consts["LEVELS"] == guides == 54, (consts, guides)
    assert consts["FLAGS"] == len(owners) == 53, (consts, len(owners))
    assert consts["GUIDES"] == guides == 54, (consts, guides)
    assert consts["ACADEMY_TOTAL"] == ready_steps == 36, (consts, ready_steps)
    assert consts["TEST_SUITES"] > 0 and consts["TEST_CASES"] > 0, consts


def test_ui_uses_labmeta_constants():
    pages = _read(os.path.join(KOTLIN, "Pages.kt"))
    for needle in ("LabMeta.LEVELS", "LabMeta.FLAGS", "LabMeta.GUIDES", "LabMeta.TEST_SUITES", "LabMeta.TEST_CASES", "LabMeta.ACADEMY_TOTAL"):
        assert needle in pages, needle
    assert pages.count("LabMeta.") >= 8, pages.count("LabMeta.")
    # 关于页的「本地靶场 / 学习模式 / 校验」口径行必须来自常量
    assert "本地靶场：${LabMeta.LEVELS} 关 · ${LabMeta.FLAGS} 颗 flag" in pages
    assert "校验：${LabMeta.TEST_SUITES} 套 ${LabMeta.TEST_CASES} 条" in pages


def test_tool_detail_visible_and_quick_run():
    pages = _read(os.path.join(KOTLIN, "Pages.kt"))
    # v1.13.4 回归：按 selectedId key 重建；头部固定（标题/描述/下一步/运行不随滚动消失），正文单独滚动承载输入框与输出
    assert "key(selectedId, detailNonce)" in pages
    # 下拉预设必须带自定义文字输入框；自定义值优先于预设传给脚本
    assert '自定义输入（可选，填了覆盖上面的固定选项）' in pages
    data = _read(os.path.join(KOTLIN, "Data.kt"))
    assert 'val custom = values[a.key]?.trim().orEmpty()' in data
    assert 'if (custom.isNotEmpty())' in data
    assert "toolDetailSwitch" not in pages
    assert "val bodyScroll = rememberScrollState()" in pages
    assert "Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(bodyScroll))" in pages
    assert "fun nextStepHint" in pages
    assert 'Pill("下一步", p.accent)' in pages
    # v1.13.4：参数输入框两列紧凑排列 + 再次点击同一工具回顶部
    assert "private fun ArgField" in pages
    assert "val argRows: List<List<ArgSpec>>" in pages
    assert "key(selectedId, detailNonce)" in pages
    # 标题区提供固定可见的「▶ 运行」主按钮；底部运行按钮复用同一个 startRun
    assert "▶ 运行" in pages
    assert "val startRun: () -> Unit" in pages
    assert "onClick = startRun" in pages
    assert pages.count("RunnerClient.run(runnerPort, runnerToken, tool.id, args)") == 1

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
    import sys
    sys.exit(main())