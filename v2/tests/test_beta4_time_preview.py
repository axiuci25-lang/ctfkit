#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_beta4_time_preview.py — 时间盲注并发进度条不得产出伪 flag 中间态。"""
import importlib.util
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "scripts", "web", "05_time", "time_engine.py")


def load_time_engine():
    spec = importlib.util.spec_from_file_location("ctfkit_time_engine", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_preview_placeholder_cannot_be_parsed_as_flag():
    mod = load_time_engine()
    slots = list("flag{l4b_union_1s_e4s") + [""] + ["}"]  # 'y' 位置尚未完成，末尾 '}' 已完成
    preview = mod.preview_slots(slots)[-36:]
    assert preview == "flag｛l4b_union_1s_e4s·｝", preview
    assert "flag{" not in preview
    assert not re.search(r"(?i)flag\{[^}{\r\n]{1,200}\}", preview)
    # 全部完成时进度条同样屏蔽花括号，只有最终结果行才会输出完整 flag
    full = mod.preview_slots(list("flag{l4b_union_1s_e4sy}"))
    assert full == "flag｛l4b_union_1s_e4sy｝"
    assert not re.search(r"(?i)flag\{[^}{\r\n]{1,200}\}", full)


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"FAIL {t.__name__}: {e}")
            import traceback
            traceback.print_exc()
    print(f"\n{len(tests) - failed} passed, {failed} failed, {len(tests)} total")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
