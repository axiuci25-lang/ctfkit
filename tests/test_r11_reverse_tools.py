#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r11_reverse_tools.py — 第 11 轮 reverse 老方向补缺 5 个脚本行为测试（pyc_info / java_class / compiler_id / bin_diff / wasm_info）。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r11-rev-")


def run(script, *args, timeout=120, with_json=True):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0, timeout=120):
    code, out, err = run(script, *args, timeout=timeout)
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def tmp(name, data=None):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    if data is not None:
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
    return p


def test_r11_rev_pyc_info():
    import py_compile
    src = tmp("pycmod.py", "import os\n\ndef hello():\n    return 'hi'\n\nhello()\n")
    dst = tmp("pycmod.pyc")
    py_compile.compile(src, cfile=dst, doraise=True)
    j = run_json("reverse/18_extra/pyc_info.py", "--file", dst)
    assert j["ok"] is True and j["same_as_current_interpreter"] is True, j
    assert j["version"] == "%d.%d" % sys.version_info[:2], j["version"]
    assert "hello" in j["code"]["names"], j["code"]["names"]
    # 伪造 3.11 头（magic 3495）→ 版本识别但不同解释器，不抽 code
    fake = struct.pack("<IIII", 3495, 0, 1700000000, 123) + b"junk"
    jf = run_json("reverse/18_extra/pyc_info.py", "--file", tmp("fake311.pyc", fake))
    assert jf["version"] == "3.11" and jf["same_as_current_interpreter"] is False and "code" not in jf, jf
    code, out, _ = run("reverse/18_extra/pyc_info.py", "--file", tmp("tiny.pyc", b"ab"))
    assert code == 2 and json.loads(out)["ok"] is False


def make_class():
    def utf(s):
        b = s.encode()
        return b"\x01" + struct.pack(">H", len(b)) + b
    cp = [utf("Hello"), b"\x07\x00\x01", utf("java/lang/Object"), b"\x07\x00\x03", utf("<init>"), utf("()V"),
          utf("Code"), utf("main"), utf("([Ljava/lang/String;)V"), utf("SourceFile"), utf("Hello.java"),
          b"\x0c\x00\x05\x00\x06", b"\x0a\x00\x04\x00\x0c"]
    out = bytearray(b"\xca\xfe\xba\xbe")
    out += struct.pack(">HHH", 0, 52, len(cp) + 1)
    for e in cp:
        out += e
    out += struct.pack(">HHHH", 0x0021, 2, 4, 0)     # access, this=#2, super=#4, interfaces=0
    out += struct.pack(">H", 0)                      # fields=0
    out += struct.pack(">H", 2)                      # methods=2
    out += struct.pack(">HHHH", 0x0001, 5, 6, 0)     # <init>()V  attrs=0
    out += struct.pack(">HHHH", 0x0009, 8, 9, 0)     # main([Ljava/lang/String;)V attrs=0
    out += struct.pack(">H", 1)                      # class attrs=1
    out += struct.pack(">HIH", 10, 2, 11)            # SourceFile len=2 idx=#11
    return bytes(out)


def test_r11_rev_java_class():
    j = run_json("reverse/18_extra/java_class.py", "--file", tmp("Hello.class", make_class()))
    assert j["ok"] is True and j["major"] == 52 and j["major_name"] == "Java 8", j
    assert j["this_class"] == "Hello" and j["super_class"] == "java/lang/Object", j
    assert [m["name"] for m in j["methods"]] == ["<init>", "main"], j["methods"]
    assert j["methods"][1]["desc"] == "([Ljava/lang/String;)V", j["methods"]
    assert j["source_file"] == "Hello.java", j
    code, out, _ = run("reverse/18_extra/java_class.py", "--file", tmp("not.class", b"not a class file"))
    assert code == 2 and json.loads(out)["ok"] is False


def test_r11_rev_compiler_id():
    cases = {
        "gcc.bin": (b"....GCC: (GNU) 11.2.0....", "gcc"),
        "go.bin": (b"xx Go build ID: abc go1.21.5 yy", "go"),
        "upx.bin": (b"UPX! UPX0 UPX1 payload", "upx"),
        "pyi.bin": (b"MEI\x0c\x0b\x0a PyInstaller stuff", "pyinstaller"),
        "dotnet.bin": (b"BSJB\x01\x00.... mscoree.dll", "dotnet"),
    }
    for fn, (data, want) in cases.items():
        j = run_json("reverse/18_extra/compiler_id.py", "--file", tmp("cid/" + fn, data))
        ids = [h["id"] for h in j["hits"]]
        assert want in ids, (fn, ids)
        assert j["primary"] == want, (fn, j["primary"], ids)
    j0 = run_json("reverse/18_extra/compiler_id.py", "--file", tmp("cid/plain.bin", b"hello world nothing here"))
    assert j0["ok"] is True and j0["hits"] == [] and j0["primary"] is None, j0


def test_r11_rev_bin_diff():
    a = tmp("diff/a.bin", b"hello world")
    b = tmp("diff/b.bin", b"hello WORLD")
    j = run_json("reverse/18_extra/bin_diff.py", "--a", a, "--b", b)
    assert j["ok"] is True and j["identical"] is False and j["diff_bytes"] == 5 and j["first_diff"] == 6, j
    assert j["region_count"] == 1, j
    r0 = j["regions"][0]
    assert (r0["start"], r0["end"], r0["len"]) == (6, 10, 5), r0
    assert r0["a_hex"].startswith("77") and r0["b_hex"].startswith("57"), r0
    j2 = run_json("reverse/18_extra/bin_diff.py", "--a", a, "--b", a)
    assert j2["identical"] is True and j2["diff_bytes"] == 0 and j2["first_diff"] is None and j2["regions"] == [], j2
    c = tmp("diff/c.bin", b"abc")
    d = tmp("diff/d.bin", b"abcdef")
    j3 = run_json("reverse/18_extra/bin_diff.py", "--a", c, "--b", d)
    assert j3["identical"] is False and j3["diff_bytes"] == 0 and j3["tail_delta"] == -3 and j3["first_diff"] is None, j3


def _leb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _sec(sid, payload):
    return bytes([sid]) + _leb(len(payload)) + payload


def _vec(items):
    return _leb(len(items)) + b"".join(items)


def _name(s):
    b = s.encode()
    return _leb(len(b)) + b


def test_r11_rev_wasm_info():
    type_sec = _sec(1, _vec([b"\x60" + _leb(0) + _leb(1) + b"\x7f"]))
    import_sec = _sec(2, _vec([_name("env") + _name("log") + b"\x00" + _leb(0)]))
    func_sec = _sec(3, _vec([_leb(0)]))
    export_sec = _sec(7, _vec([_name("add") + b"\x00" + _leb(1)]))
    body = _leb(0) + b"\x41" + _leb(42) + b"\x0b"
    code_sec = _sec(10, _vec([_leb(len(body)) + body]))
    wasm = b"\x00asm" + struct.pack("<I", 1) + type_sec + import_sec + func_sec + export_sec + code_sec
    j = run_json("reverse/18_extra/wasm_info.py", "--file", tmp("add.wasm", wasm))
    assert j["ok"] is True and j["version"] == 1, j
    assert [s["name"] for s in j["sections"]] == ["type", "import", "function", "export", "code"], j["sections"]
    assert j["types_count"] == 1 and j["func_count"] == 1, j
    assert j["imports"] == [{"module": "env", "name": "log", "kind": "func"}], j["imports"]
    assert j["exports"] == [{"name": "add", "kind": "func", "index": 1}], j["exports"]
    code, out, _ = run("reverse/18_extra/wasm_info.py", "--file", tmp("bad.wasm", b"not wasm data"))
    assert code == 2 and json.loads(out)["ok"] is False


def test_r11_rev_scripts_help():
    for s in ("pyc_info", "java_class", "compiler_id", "bin_diff", "wasm_info"):
        code, out, err = run("reverse/18_extra/%s.py" % s, "--help", with_json=False)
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