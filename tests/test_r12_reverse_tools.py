#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r12_reverse_tools.py — 第 12 轮 reverse 补缺第 2 批 5 个脚本测试（macho_info / dex_info / ar_archive / apk_info / symbol_demangle）。"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r12-rev-")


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


def make_macho64():
    seg = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__TEXT".ljust(16, b"\x00"), 0x100000000, 0x1000, 0, 0x1000, 5, 5, 0, 0)
    path = b"/usr/lib/libSystem.B.dylib\x00"
    pad = (-(24 + len(path))) % 8
    dyl = struct.pack("<IIIIII", 0xC, 24 + len(path) + pad, 24, 0, 0, 0) + path + b"\x00" * pad
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 2, len(seg) + len(dyl), 0, 0)
    return hdr + seg + dyl


def test_r12_rev_macho_info():
    j = run_json("reverse/18_extra/macho_info.py", "--file", tmp("macho/app_le", make_macho64()))
    assert j["ok"] is True and j["kind"] == "64" and j["cputype"] == "ARM64" and j["filetype"] == "EXECUTE" and j["ncmds"] == 2, j
    assert j["segments"] == ["__TEXT"], j["segments"]
    assert j["dylibs"] == ["/usr/lib/libSystem.B.dylib"], j["dylibs"]
    fat = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x0100000C, 0, 4096, 100, 12) + b"\x00" * 32
    j2 = run_json("reverse/18_extra/macho_info.py", "--file", tmp("macho/fat.bin", fat))
    assert j2["kind"] == "fat" and j2["arch_count"] == 1 and j2["arches"][0]["cputype"] == "ARM64", j2
    assert j2["arches"][0]["offset"] == 4096 and j2["arches"][0]["size"] == 100, j2
    code, out, _ = run("reverse/18_extra/macho_info.py", "--file", tmp("macho/bad.bin", b"not macho data here......"))
    assert code == 2 and json.loads(out)["ok"] is False


def _uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _str_item(s):
    b = s.encode()
    return _uleb(len(s)) + b + b"\x00"


def make_dex():
    s0, s1 = "Lcom/Hello;", "main"
    d = bytearray(0x9C)
    d[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", d, 36, 0x70)            # header_size
    struct.pack_into("<II", d, 56, 2, 0x70)        # string_ids size/off
    struct.pack_into("<II", d, 64, 1, 0x78)        # type_ids size/off
    struct.pack_into("<II", d, 96, 1, 0x7C)        # class_defs size/off
    i0 = 0x9C
    i1 = i0 + len(_str_item(s0))
    struct.pack_into("<II", d, 0x70, i0, i1)
    struct.pack_into("<I", d, 0x78, 0)             # type 0 → string 0
    struct.pack_into("<IIIIIIII", d, 0x7C, 0, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0, 0)
    data = bytes(d) + _str_item(s0) + _str_item(s1)
    full = bytearray(data)
    struct.pack_into("<I", full, 32, len(full))    # file_size
    return bytes(full)


def test_r12_rev_dex_info():
    j = run_json("reverse/18_extra/dex_info.py", "--file", tmp("dex/classes.dex", make_dex()))
    assert j["ok"] is True and j["version"] == "035" and j["string_count"] == 2, j
    assert j["strings"] == ["Lcom/Hello;", "main"], j["strings"]
    assert j["types"] == ["Lcom/Hello;"] and j["classes"] == ["Lcom/Hello;"], (j["types"], j["classes"])
    assert j["class_count"] == 1 and j["file_size"] == len(make_dex()), j
    code, out, _ = run("reverse/18_extra/dex_info.py", "--file", tmp("dex/bad.dex", b"nope" * 40))
    assert code == 2 and json.loads(out)["ok"] is False


def _ar_member(name, data):
    hdr = (name.ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8) +
           str(len(data)).ljust(10) + "`\n")
    assert len(hdr) == 60, len(hdr)
    out = hdr.encode("ascii") + data
    if len(data) % 2:
        out += b"\n"
    return out


def test_r12_rev_ar_archive():
    ar = b"!<arch>\n" + _ar_member("/", b"\x00\x00\x00\x00") + _ar_member("a.o", b"AAAA") + _ar_member("b.o", b"BBBBB")
    j = run_json("reverse/18_extra/ar_archive.py", "--file", tmp("ar/libx.a", ar))
    assert j["ok"] is True and j["count"] == 3 and j["object_count"] == 2 and j["has_symbol_table"] is True, j
    names = [m["name"] for m in j["members"]]
    assert names[0] == "/" and names[1:] == ["a.o", "b.o"], names
    assert [m["size"] for m in j["members"][1:]] == [4, 5], [m["size"] for m in j["members"]]
    assert j["members"][0]["kind"] == "symtab" and j["members"][1]["kind"] == "member", j["members"]
    code, out, _ = run("reverse/18_extra/ar_archive.py", "--file", tmp("ar/bad.a", b"not an archive"))
    assert code == 2 and json.loads(out)["ok"] is False


def test_r12_rev_apk_info():
    p = tmp("apk/demo.apk")
    with zipfile.ZipFile(p, "w") as z:
        for name in ("AndroidManifest.xml", "resources.arsc", "classes.dex", "classes2.dex",
                     "lib/arm64-v8a/libfoo.so", "lib/armeabi-v7a/libbar.so", "assets/flag.txt", "META-INF/CERT.RSA"):
            z.writestr(name, "x")
    j = run_json("reverse/18_extra/apk_info.py", "--file", p)
    assert j["ok"] is True and j["entries"] == 8, j
    assert j["has_manifest"] is True and j["has_resources"] is True, j
    assert j["dex_count"] == 2 and j["dex_files"] == ["classes.dex", "classes2.dex"], j["dex_files"]
    assert j["abis"] == ["arm64-v8a", "armeabi-v7a"] and j["native_lib_count"] == 2, j
    assert j["assets"] == ["assets/flag.txt"] and j["signers"] == ["META-INF/CERT.RSA"], j
    code, out, _ = run("reverse/18_extra/apk_info.py", "--file", tmp("apk/bad.apk", b"not a zip"))
    assert code == 2 and json.loads(out)["ok"] is False


def test_r12_rev_symbol_demangle():
    syms = "_ZN4core3fmt5write17h0123456789abcdefE,_ZN3foo3barEv,__ZN3baz3quxE,printf,_Z5helloPKc"
    j = run_json("reverse/18_extra/symbol_demangle.py", "--symbols", syms)
    assert j["ok"] is True and j["total"] == 5 and j["demangled"] == 4, j
    rows = {r["input"]: r for r in j["rows"]}
    assert rows["_ZN4core3fmt5write17h0123456789abcdefE"]["output"] == "core::fmt::write", rows
    assert rows["_ZN4core3fmt5write17h0123456789abcdefE"]["kind"] == "rust-legacy", rows
    assert rows["_ZN3foo3barEv"]["output"] == "foo::bar" and rows["_ZN3foo3barEv"]["kind"] == "cpp-itanium", rows
    assert rows["__ZN3baz3quxE"]["output"] == "baz::qux", rows
    assert rows["printf"]["kind"] == "unchanged" and rows["printf"]["output"] == "printf", rows
    assert rows["_Z5helloPKc"]["output"] == "hello" and rows["_Z5helloPKc"]["kind"] == "cpp-basic", rows


def test_r12_rev_scripts_help():
    for s in ("macho_info", "dex_info", "ar_archive", "apk_info", "symbol_demangle"):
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