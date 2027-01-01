#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_beta3_reverse_tools.py — 2.1.0-beta3 Reverse 深度工具行为测试（仅标准库，真跑脚本 + 现场造夹具）。"""
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = os.path.join(ROOT, "v2", "tools", "reverse", "19_deep")
TMP = tempfile.mkdtemp(prefix="ctfkit-revdeep-test-")


def run(script, *args, expect=0):
    p = subprocess.run([sys.executable, os.path.join(TOOLS, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    assert p.returncode == expect, (script, args, p.returncode, p.stdout[-500:], p.stderr[-500:])
    return p.stdout


def run_json(script, *args, expect=0):
    return json.loads(run(script, *args, "--json", expect=expect))


def tmp_path(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


# ---------------- Godot PCK fixture ----------------
def build_godot_pck(entries, pack_format=2, engine=(4, 2, 1), encrypt_first=False):
    ver = struct.pack("<III", *engine)
    body = bytearray()
    header = bytearray(b"GDPC")
    header += struct.pack("<I", pack_format) + ver
    if pack_format >= 2:
        header += struct.pack("<I", 0) + struct.pack("<Q", 0) + b"\x00" * 64
    else:
        header += b"\x00" * 64
    header += struct.pack("<I", len(entries))
    # directory first (compute data offsets after directory size unknown; path lengths fixed)
    dir_place = 0
    toc = bytearray()
    for path, data, eflags in entries:
        pb = path.encode("utf-8") + b"\x00"
        toc += struct.pack("<I", len(pb)) + pb
        md5 = __import__("hashlib").md5(data).digest()
        toc += struct.pack("<QQ", dir_place, len(data)) + md5
        if pack_format >= 2:
            toc += struct.pack("<I", eflags)
        dir_place += len(data)
    data_start = len(header) + len(toc)
    # patch offsets now known: rebuild toc with proper offsets
    toc = bytearray()
    off = data_start
    for path, data, eflags in entries:
        pb = path.encode("utf-8") + b"\x00"
        toc += struct.pack("<I", len(pb)) + pb
        md5 = __import__("hashlib").md5(data).digest()
        toc += struct.pack("<QQ", off, len(data)) + md5
        if pack_format >= 2:
            toc += struct.pack("<I", eflags)
        off += len(data)
    out = bytes(header) + bytes(toc) + b"".join(d for _, d, _ in entries)
    return out


def test_godot_pck_parse_and_extract():
    pck = build_godot_pck([
        ("res://scripts/main.gd", b'extends Node\nfunc _ready():\n    print("hello godot")\n', 0),
        ("res://flag.txt", b"secret: flag{godot_pck_demo_7b1e}\n", 0),
    ])
    p = tmp_path("godot/chall.pck")
    open(p, "wb").write(pck)
    j = run_json("godot_pck.py", "--file", p)
    assert j["ok"] and j["format"] == "godot_pck" and j["engine_version"] == "4.2.1", j
    assert j["pack_format"] == 2 and j["file_count"] == 2, j
    assert "flag{godot_pck_demo_7b1e}" in j["flags"], j["flags"]
    txt = [e for e in j["entries"] if e["path"].endswith("main.gd")][0]
    assert "hello godot" in txt.get("text_sample", "")
    outd = tmp_path("godot/extract")
    j2 = run_json("godot_pck.py", "--file", p, "--extract", "--out", outd)
    assert len(j2["extracted"]) == 2, j2["extracted"]
    assert os.path.isfile(os.path.join(outd, "flag.txt"))


def test_godot_pck_embedded_in_pe():
    pck = build_godot_pck([("res://flag.txt", b"flag{godot_embedded_pck_2f9c}", 0)], pack_format=1, engine=(3, 5, 3))
    p = tmp_path("godot/game.exe")
    # 假 PE 前缀 + PCK；PCK 内偏移是相对 PCK 自身（本工具按 pck_base 尝试）
    open(p, "wb").write(b"MZ" + b"\x00" * 0x200 + pck)
    j = run_json("godot_pck.py", "--file", p)
    assert j["ok"] and j["pck_base"] == 0x202 and j["data_base_kind"] == "pck_base", j
    assert "flag{godot_embedded_pck_2f9c}" in j["flags"], j["flags"]


# ---------------- .NET fixture ----------------
def compress_uint(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return bytes([0x80 | (n >> 8), n & 0xFF])
    return bytes([0xC0 | (n >> 24), (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])


def build_dotnet(user_text="flag{dotnet_us_heap_5c3a}", **kwargs):
    user_text = kwargs.get("flag", user_text)
    version = b"v4.0.30319\x00"
    ver_pad = version + b"\x00" * ((4 - len(version) % 4) % 4)
    strings_heap = b"\x00MainClass\x00System.Object\x00GetFlag\x00"
    us = bytearray(b"\x00")
    body = user_text.encode("utf-16-le") + b"\x00"
    us += compress_uint(len(body)) + body
    # 两个 stream header：#Strings 与 #US
    stream_headers = b""
    s1name = b"#Strings\x00\x00\x00\x00"
    s2name = b"#US\x00"
    hdr_len = 16 + len(ver_pad) + 4 + len(s1name) + 8 + len(s2name) + 8
    off_strings = hdr_len
    off_us = off_strings + len(strings_heap)
    stream_headers += struct.pack("<II", off_strings, len(strings_heap)) + s1name
    stream_headers += struct.pack("<II", off_us, len(us)) + s2name
    root = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(ver_pad)) + ver_pad + struct.pack("<HH", 0, 2) + stream_headers
    assert len(root) == hdr_len
    return b"MZ" + b"\x00" * 0x3E + root + strings_heap + bytes(us)


def test_dotnet_metadata_and_user_strings():
    p = tmp_path("dotnet/sample.exe")
    open(p, "wb").write(build_dotnet())
    j = run_json("dotnet_meta.py", "--file", p)
    assert j["ok"] and j["kind"] == "dotnet", j
    assert j["metadata_version"] == "v4.0.30319", j
    assert "#Strings" in j["stream_names"] and "#US" in j["stream_names"], j["stream_names"]
    assert "MainClass" in j["strings"] and "GetFlag" in j["strings"], j["strings"]
    assert any("flag{dotnet_us_heap_5c3a}" in s for s in j["user_strings"]), j["user_strings"]
    assert "flag{dotnet_us_heap_5c3a}" in j["flags"], j["flags"]


def test_dotnet_rejects_non_pe():
    p = tmp_path("dotnet/plain.bin")
    open(p, "wb").write(b"not a dotnet assembly")
    j = run_json("dotnet_meta.py", "--file", p, expect=2)
    assert j["ok"] is False and "BSJB" in j["error"], j


# ---------------- Unity metadata fixture ----------------
def build_unity_metadata(version=24, flag="flag{unity_il2cpp_9e2b}"):
    header_size = 128
    strings = b"\x00".join([b"PlayerController", b"UpdateHealth", b"GetFlag", b"MainAssembly"]) + b"\x00"
    header = bytearray(header_size)
    struct.pack_into("<II", header, 0, 0xFAB11BAF, version)
    struct.pack_into("<II", header, 24, header_size, len(strings))
    body = bytes(header) + strings + b"\x00" * 16 + flag.encode() + b"\x00"
    return body


def test_unity_metadata_parse():
    p = tmp_path("unity/global-metadata.dat")
    open(p, "wb").write(build_unity_metadata())
    j = run_json("unity_meta.py", "--file", p)
    assert j["ok"] and j["kind"] == "metadata" and j["version"] == 24, j
    assert "PlayerController" in j["strings"] and "GetFlag" in j["strings"], j["strings"]
    assert "flag{unity_il2cpp_9e2b}" in j["flags"], j["flags"]


def test_unity_metadata_in_apk():
    meta = build_unity_metadata(flag="flag{unity_in_apk_1d7f}")
    apk = tmp_path("unity/unity.apk")
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("lib/arm64-v8a/libil2cpp.so", b"\x7fELF" + b"il2cpp" * 10)
        zf.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", meta)
    j = run_json("unity_meta.py", "--file", apk)
    assert j["ok"] and j["kind"] == "apk" and j["unity"], j
    assert any(e["name"].endswith("libil2cpp.so") for e in j["unity_entries"]), j["unity_entries"]
    assert "flag{unity_in_apk_1d7f}" in j["flags"], j["flags"]


# ---------------- PyInstaller fixture ----------------
def build_pyinstaller(entries, pyvers=313):
    """entries: [(name, payload, compressed: bool, typecode)]"""
    data = bytearray(b"PREPENDED-EXE-STUB" + b"\x00" * 64)
    toc_entries = bytearray()
    for name, payload, compressed, tc in entries:
        pos = len(data)
        if compressed:
            blob = zlib.compress(payload)
        else:
            blob = payload
        data += blob
        nb = name.encode() + b"\x00"
        entry_size = 17 + len(nb)
        toc_entries += struct.pack(">IIIIB", entry_size, pos, len(blob), len(payload), ord(tc)) + nb
    toc_offset = len(data)
    data += toc_entries
    package_len = len(data) + 88
    pylib = b"python313.dll".ljust(64, b"\x00")
    cookie = b"MEI\014\013\012\013\016" + struct.pack(">IIII", package_len, toc_offset, len(toc_entries), pyvers) + pylib
    return bytes(data) + cookie


def test_pyinstaller_scan_toc_flags_and_extract():
    p = tmp_path("pyi/app.exe")
    open(p, "wb").write(build_pyinstaller([
        ("flagmod", b'print("flag{pyinstaller_carchive_8a4d}")\n', False, "s"),
        ("compressed_data", b"hidden flag{pyi_zlib_entry_6c1f} tail", True, "z"),
        ("plain.bin", b"\x00\x01\x02", False, "b"),
    ]))
    j = run_json("pyinstaller_scan.py", "--file", p)
    assert j["ok"] and j["format"] == "pyinstaller" and j["entry_count"] == 3, j
    assert "flag{pyinstaller_carchive_8a4d}" in j["flags"], j["flags"]
    assert "flag{pyi_zlib_entry_6c1f}" in j["flags"], j["flags"]
    assert j["python_version"] == "3.13", j["python_version"]
    outd = tmp_path("pyi/out")
    j2 = run_json("pyinstaller_scan.py", "--file", p, "--extract", "--out", outd)
    assert len(j2["extracted"]) == 3 and os.path.isfile(os.path.join(outd, "flagmod")), j2["extracted"]


def test_pyinstaller_rejects_other():
    p = tmp_path("pyi/nope.bin")
    open(p, "wb").write(b"nothing here")
    j = run_json("pyinstaller_scan.py", "--file", p, expect=2)
    assert j["ok"] is False and "MEI" in j["error"], j


# ---------------- Flutter / deep triage ----------------
def write_flutter_apk(path, flag="flag{flutter_apk_4d6a}"):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
        zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF" + b"Flutter 3.19.2 (stable)\x00" + b"\x00" * 64)
        zf.writestr("lib/arm64-v8a/libapp.so", b"\x7fELF" + b"_kDartIsolateSnapshotData\x00" + b"_kDartIsolateSnapshotInstructions\x00")
        zf.writestr("assets/flutter_assets/version", b"3.19.2\n")
        zf.writestr("assets/flutter_assets/flags.txt", flag.encode())


def test_flutter_scan_apk_and_libapp():
    apk = tmp_path("flutter/chall.apk")
    write_flutter_apk(apk)
    j = run_json("flutter_scan.py", "--file", apk)
    assert j["ok"] and j["flutter"] and j["kind"] == "apk_flutter", j
    assert any("libflutter.so" in e["name"] for e in j["libflutter"]), j["libflutter"]
    assert any("libapp.so" in e["name"] for e in j["libapp"]), j["libapp"]
    assert any("3.19.2" in x for x in j["engine_version"]), j["engine_version"]
    assert "flag{flutter_apk_4d6a}" in j["flags"], j["flags"]
    # raw libapp fixture
    libapp = tmp_path("flutter/libapp.so")
    open(libapp, "wb").write(b"\x7fELF" + b"_kDartIsolateSnapshotData\x00" + b"_kDartVmSnapshotData\x00" + b"flag{flutter_libapp_raw_1e5b}")
    j2 = run_json("flutter_scan.py", "--file", libapp)
    assert j2["flutter"] and j2["kind"] == "libapp" and "flag{flutter_libapp_raw_1e5b}" in j2["flags"], j2
    # non-flutter
    plain = tmp_path("flutter/plain.bin")
    open(plain, "wb").write(b"hello world")
    j3 = run_json("flutter_scan.py", "--file", plain)
    assert j3["flutter"] is False and j3["kind"] == "not_flutter", j3


def test_deep_triage_multicarriers():
    fixtures = []
    apk = tmp_path("deep/flutter.apk")
    write_flutter_apk(apk, flag="flag{deep_flutter_0a9c}")
    fixtures.append((apk, "flutter", ["rev_flutter_scan"], "flag{deep_flutter_0a9c}"))
    pck = tmp_path("deep/godot.pck")
    open(pck, "wb").write(build_godot_pck([("res://flag.txt", b"flag{deep_godot_b3e1}", 0)]))
    fixtures.append((pck, "godot-pck", ["rev_godot_pck"], "flag{deep_godot_b3e1}"))
    exe = tmp_path("deep/net.exe")
    open(exe, "wb").write(build_dotnet(flag="flag{deep_dotnet_71af}"))
    fixtures.append((exe, "dotnet", ["rev_dotnet_meta"], "flag{deep_dotnet_71af}"))
    pyi = tmp_path("deep/pyi.exe")
    open(pyi, "wb").write(build_pyinstaller([("mod.pyc", b"flag{deep_pyi_2f4c}", False, "s")]))
    fixtures.append((pyi, "pyinstaller", ["rev_pyinstaller"], "flag{deep_pyi_2f4c}"))
    wasm = tmp_path("deep/chall.wasm")
    open(wasm, "wb").write(b"\x00asm" + struct.pack("<I", 1) + b"\x00" * 16)
    fixtures.append((wasm, "wasm", ["rev_wasm_info"], None))
    for f, expect_id, expect_tools, expect_flag in fixtures:
        j = run_json("deep_triage.py", "--file", f)
        assert j["ok"] and j["primary"]["id"] == expect_id, (f, j["primary"], j["carriers"])
        for t in expect_tools:
            assert t in j["recommended_tools"], (f, t, j["recommended_tools"])
        if expect_flag:
            assert expect_flag in j["flags"], (f, j["flags"])
    # Godot PCK needs rev_deep_triage primary "godot-pck"; in Rust chain we map both godot ids.
    # 原生 ELF 假体：带 Flutter 特征
    elf = tmp_path("deep/flutter_lib.so")
    open(elf, "wb").write(b"\x7fELF" + b"libflutter.so\x00" + b"Flutter 3.22.0\x00")
    je = run_json("deep_triage.py", "--file", elf)
    ids = {c["id"] for c in je["carriers"]}
    assert "elf" in ids and "flutter" in ids, ids
    assert "rev_ghidra_headless" in je["recommended_tools"], je["recommended_tools"]


# ---------------- Ghidra headless ----------------
def test_ghidra_unavailable_is_graceful():
    sample = tmp_path("ghidra/chall.bin")
    open(sample, "wb").write(b"\x7fELF" + b"\x00" * 128)
    j = run_json("ghidra_headless.py", "--file", sample, "--ghidra-home", tmp_path("ghidra/no_such_home"))
    assert j["ok"] and j["available"] is False and j["status"] == "ghidra_not_found", j
    assert "analyzeHeadless" in j["command_template"] and "install_hint" in j, j
    # 文本模式也 exit 0
    out = run("ghidra_headless.py", "--file", sample, "--ghidra-home", tmp_path("ghidra/no_such_home"))
    assert "未找到 analyzeHeadless" in out and "DumpDecomp.java" in out, out


def test_ghidra_fake_headless_runs_and_dumps():
    sample = tmp_path("ghidra/fake_target.elf")
    open(sample, "wb").write(b"\x7fELF" + b"fake target" + b"\x00" * 64)
    home = tmp_path("ghidra/fake_ghidra")
    support = os.path.join(home, "support")
    os.makedirs(support, exist_ok=True)
    bat = os.path.join(support, "analyzeHeadless.bat")
    fake_py = os.path.join(support, "fake_headless.py")
    with open(fake_py, "w", encoding="utf-8") as f:
        f.write("import json, os\n")
        f.write("d = os.environ['CTFKIT_GHIDRA_OUT']\n")
        f.write("os.makedirs(d, exist_ok=True)\n")
        f.write("open(os.path.join(d, 'functions.txt'), 'w', encoding='utf-8').write('00401000\\tmain\\n00401100\\tcheck_flag\\n')\n")
        f.write("open(os.path.join(d, 'decompiled.c'), 'w', encoding='utf-8').write('void main() { char *s = \"flag{ghidra_fake_headless_3c7a}\"; }\\n/* check_flag */\\n')\n")
        f.write("json.dump({'program':'fake_target.elf','functions':2,'decompiled':2}, open(os.path.join(d, 'summary.json'), 'w', encoding='utf-8'))\n")
    with open(bat, "w", encoding="ascii", newline="\r\n") as f:
        f.write("@echo off\r\n")
        f.write('if "%CTFKIT_GHIDRA_OUT%"=="" exit /b 3\r\n')
        f.write('"%s" "%s"\r\n' % (sys.executable, fake_py))
        f.write("exit /b %ERRORLEVEL%\r\n")
    outd = tmp_path("ghidra/out")
    j = run_json("ghidra_headless.py", "--file", sample, "--ghidra-home", home, "--out", outd, "--timeout", "30")
    assert j["ok"] and j["available"] and j["decompiled"] and j["status"] == "decompiled", j
    assert j["functions_count"] == 2 and j["decompiled_count"] == 2, j
    assert "flag{ghidra_fake_headless_3c7a}" in j["flags"], j["flags"]
    assert os.path.isfile(os.path.join(outd, "decompiled.c")) and os.path.isfile(os.path.join(outd, "functions.txt")), outd
    assert "DumpDecomp.java" in j["command"] and "analyzeHeadless.bat" in j["command"], j["command"]


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    verbose = "-v" in sys.argv or "--verbose" in sys.argv
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e))
            print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
            if verbose:
                import traceback
                traceback.print_exc()
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
