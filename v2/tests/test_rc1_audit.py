#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_rc1_audit.py — 2.1.0-rc1 巡检回归（manifest select/契约一致性、遗留工具参数修复）。"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MANIFEST = os.path.join(ROOT, "v2", "manifest", "manifest.v2.json")
UNICODE_EXTRACT = os.path.join(ROOT, "scripts", "reverse", "03_strings", "unicode_extract.py")
CAPSTONE_DUMP = os.path.join(ROOT, "scripts", "reverse", "07_disasm", "capstone_dump.py")


def test_manifest_selects_and_contract_args_consistent():
    with open(MANIFEST, encoding="utf-8") as f:
        m = json.load(f)
    for t in m["tools"]:
        keys = {a["key"] for a in t.get("args", [])}
        for a in t.get("args", []):
            if a.get("type") == "select":
                assert a.get("allowCustom"), f"{t['id']}.{a['key']} select 未允许自定义输入"
                assert a.get("options"), f"{t['id']}.{a['key']} select 缺少预设选项"
        for c in (t.get("contract") or {}).get("consumes", []):
            if c.get("arg"):
                assert c["arg"] in keys, f"{t['id']} consumes {c.get('key')} 绑定了不存在的 arg {c['arg']}"
    by_id = {t["id"]: t for t in m["tools"]}
    ue = next(a for a in by_id["unicode_extract"]["args"] if a["key"] == "enc")
    assert ue["allowCustom"] and {o["value"] for o in ue["options"]} == {"both", "gbk", "utf16le"}, ue
    cd = next(a for a in by_id["capstone_dump"]["args"] if a["key"] == "arch")
    assert cd["allowCustom"] and {"x64", "x86", "arm64", "arm", "thumb", "mips"} <= {o["value"] for o in cd["options"]}, cd
    assert not any(c.get("arg") == "base" for c in by_id["flag_hunt"]["contract"]["consumes"])


def test_unicode_extract_enc_aliases_and_both():
    tmp = tempfile.mkdtemp(prefix="ctfkit-rc1-unicode-")
    path = os.path.join(tmp, "sample.bin")
    gbk_text = "中文测试样本"
    wide_text = "宽字符测试样本"
    with open(path, "wb") as f:
        f.write(b"\x00" * 8 + gbk_text.encode("gbk") + b"\x00" * 8)
        f.write(wide_text.encode("utf-16le") + b"\x00" * 8)
    for enc, expects in (("both", [gbk_text, wide_text]), ("utf16", [wide_text]), ("utf16le", [wide_text]), ("gbk", [gbk_text])):
        p = subprocess.run([sys.executable, UNICODE_EXTRACT, path, "--enc", enc], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
        assert p.returncode == 0, (enc, p.returncode, p.stdout[-400:], p.stderr[-400:])
        for expect in expects:
            assert expect in p.stdout, f"--enc {enc} 未抽出 {expect}: {p.stdout[-400:]}"


def test_capstone_dump_rejects_unknown_arch_cleanly():
    tmp = tempfile.mkdtemp(prefix="ctfkit-rc1-capstone-")
    stub_dir = os.path.join(tmp, "stub")
    os.makedirs(stub_dir, exist_ok=True)
    with open(os.path.join(stub_dir, "capstone.py"), "w", encoding="utf-8") as f:
        f.write(
            "CS_ARCH_X86=0; CS_ARCH_ARM=1; CS_ARCH_ARM64=2; CS_ARCH_MIPS=3\n"
            "CS_MODE_32=0; CS_MODE_64=1; CS_MODE_ARM=2; CS_MODE_THUMB=3; CS_MODE_MIPS32=4\n"
            "class Cs:\n    def __init__(self, *a, **k): raise RuntimeError('stub capstone should not disassemble on invalid arch')\n"
        )
    path = os.path.join(tmp, "sample.bin")
    data = b"\x7fELF\x02\x01" + b"\x00" * 0x12 + (0x400000).to_bytes(8, "little") + b"\x00" * 256
    with open(path, "wb") as f:
        f.write(data)
    env = dict(os.environ)
    env["PYTHONPATH"] = stub_dir + os.pathsep + env.get("PYTHONPATH", "")
    p = subprocess.run([sys.executable, CAPSTONE_DUMP, path, "--arch", "riscv64"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, env=env)
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert "不支持的架构 riscv64" in p.stdout, p.stdout
    # 缺 --arch 值时打印用法并正常退出，不静默回退 x64
    p2 = subprocess.run([sys.executable, CAPSTONE_DUMP, path, "--arch"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, env=env)
    assert p2.returncode == 0 and "capstone_dump.py" in p2.stdout, (p2.returncode, p2.stdout, p2.stderr)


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
