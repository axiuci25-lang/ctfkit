#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_beta3_pwn_heap_tools.py — 2.1.0-beta3 Pwn 堆工具行为测试（仅标准库 + 现场造 ELF/假 libc）。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = os.path.join(ROOT, "v2", "tools", "pwn", "82_pwn_heap")
TMP = tempfile.mkdtemp(prefix="ctfkit-heap-test-")


def run(script, *args, expect=0):
    p = subprocess.run([sys.executable, os.path.join(TOOLS, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    assert p.returncode == expect, (script, args, p.returncode, p.stdout[-600:], p.stderr[-600:])
    return p.stdout


def run_json(script, *args, expect=0):
    return json.loads(run(script, *args, "--json", expect=expect))


def tmp_path(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def build_heap_elf(symbols=None, canary=False, menu=True, glibc_ver=b"2.31"):
    """最小 ELF64：.dynstr/.dynsym/.dynamic/.shstrtab + 菜单字符串。"""
    if symbols is None:
        symbols = ["malloc", "free", "calloc", "realloc", "read", "puts", "printf", "gets", "system"]
    if canary and "__stack_chk_fail" not in symbols:
        symbols = ["__stack_chk_fail"] + symbols
    names = b"\x00.shstrtab\x00.dynstr\x00.dynsym\x00.dynamic\x00"
    dynstr = b"\x00" + b"".join(s.encode() + b"\x00" for s in symbols)
    syms = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    for s in symbols:
        syms.append(struct.pack("<IBBHQQ", dynstr.index(s.encode() + b"\x00"), 0x12, 0, 0, 0, 0))
    dynsym = b"".join(syms)
    dyn = struct.pack("<qQ", 30, 8) + struct.pack("<qQ", 0, 0)
    nph = 4  # PT_LOAD + GNU_STACK + RELRO + DYNAMIC
    phoff = 64
    data_off = phoff + nph * 56
    off_dynstr = data_off
    off_dynsym = off_dynstr + len(dynstr)
    off_dynamic = off_dynsym + len(dynsym)
    off_shstrtab = off_dynamic + len(dyn)
    shoff = off_shstrtab + len(names)
    shnum = 5
    total = shoff + shnum * 64
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0x401000, phoff, shoff, 0, 64, 56, nph, 64, shnum, 4)
    phdrs = b""
    phdrs += struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)
    phdrs += struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 0x10)
    phdrs += struct.pack("<IIQQQQQQ", 0x6474E552, 4, 0, 0x400000, 0x400000, 0x100, 0x100, 1)
    phdrs += struct.pack("<IIQQQQQQ", 2, 6, off_dynamic, 0x400000 + off_dynamic, 0, len(dyn), len(dyn), 8)
    blobs = [dynstr, dynsym, dyn, names]

    def shdr(name_off, typ, flags, addr, off, size, link, info, align, entsize):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, link, info, align, entsize)

    shdrs = b"\x00" * 64
    shdrs += shdr(names.index(b".dynstr"), 3, 2, 0, off_dynstr, len(dynstr), 0, 0, 1, 0)
    shdrs += shdr(names.index(b".dynsym"), 11, 2, 0, off_dynsym, len(dynsym), 1, 1, 8, 24)
    shdrs += shdr(names.index(b".dynamic"), 6, 3, 0, off_dynamic, len(dyn), 0, 0, 8, 16)
    shdrs += shdr(names.index(b".shstrtab"), 3, 0, 0, off_shstrtab, len(names), 0, 0, 1, 0)
    out = ehdr + phdrs + b"".join(blobs) + shdrs
    assert len(out) == total
    extra = b"\n"
    if menu:
        extra += (b"=== Note Manager ===\n\x00"
                  b"1. add note\n\x00" b"2. edit note\n\x00" b"3. delete note\n\x00"
                  b"4. show note\n\x00" b"5. exit\n\x00"
                  b"size: \x00content: \x00index: \x00")
    extra += b"GLIBC_2." + glibc_ver.split(b".")[-1] + b"\x00more\x00"
    return out + extra


def test_heap_triage_menu_elf_and_glibc_inference():
    p = tmp_path("elf/menu_231")
    open(p, "wb").write(build_heap_elf(canary=True, glibc_ver=b"2.31"))
    j = run_json("heap_triage.py", "--file", p)
    assert j["ok"] and j["arch"] == "amd64" and j["bits"] == 64, j
    for f in ("malloc", "free", "calloc", "read", "puts"):
        assert f in j["heap_imports"] + j["io_imports"] + j["out_imports"], (f, j)
    assert j["heap_api"] is True and j["heap_menu"] is True, j
    for op in ("add", "edit", "free", "show", "exit"):
        assert op in j["op_summary"], (op, j["op_summary"], j["ops"])
    assert j["primitive"] == "tcache_poison", j["primitive"]
    techs = j["recommended_techniques"]
    for t in ("tcache_poison", "uaf", "fastbin_dup", "unsorted_leak"):
        assert t in techs, (t, techs)
    libc = j["libc"]
    assert libc["version"] == "2.31(min)" and libc["source"] == "elf_glibc_version_req_min", libc
    f = libc["features"]
    assert f["safe_linking"] is False and f["tcache"] is True and f["tcache_key"] is True and f["hooks_available"] is True, f
    assert "tcache" in j["bins"], j["bins"]
    assert j["protections"]["canary"] is True and j["protections"]["pie"] is True, j["protections"]
    out = run("heap_triage.py", "--file", p)
    assert "HeapTriage" in out and "菜单操作" in out and "tcache_poison" in out, out


def test_heap_triage_libc_235_features_and_fsop():
    elf = tmp_path("elf/menu_unknown")
    open(elf, "wb").write(build_heap_elf(glibc_ver=b"2.31"))
    fake_libc = tmp_path("libc/libc_235.so")
    open(fake_libc, "wb").write(b"GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3) stable release version 2.35.\n\x00" + b"\x7fELF" + b"\x00" * 32)
    j = run_json("heap_triage.py", "--file", elf, "--libc", fake_libc)
    libc = j["libc"]
    assert libc["version"] == "2.35" and libc["source"] == "libc_banner", libc
    f = libc["features"]
    assert f["safe_linking"] is True and f["hooks_available"] is False and f["tcache_key"] is True, f
    assert "fsop" in j["recommended_techniques"], j["recommended_techniques"]
    assert any("__free_hook" in n for n in j["notes"]), j["notes"]
    assert "fsop" in [c["technique"] for c in j["candidates"]]
    # 2.27 特性
    fake2 = tmp_path("libc/libc_227.so")
    open(fake2, "wb").write(b"GNU C Library (GNU libc) stable release version 2.27.\n\x00")
    j2 = run_json("heap_triage.py", "--file", elf, "--libc", fake2)
    f2 = j2["libc"]["features"]
    assert j2["libc"]["version"] == "2.27" and f2["safe_linking"] is False and f2["tcache_key"] is False and f2["hooks_available"] is True, f2


def test_heap_triage_non_heap_and_non_elf():
    p = tmp_path("elf/plain_noheap")
    open(p, "wb").write(build_heap_elf(symbols=["puts", "printf"], menu=False))
    j = run_json("heap_triage.py", "--file", p)
    assert j["ok"] and j["heap_api"] is False and j["heap_menu"] is False, j
    assert j["primitive"] == "", j
    bad = tmp_path("elf/notelf")
    open(bad, "wb").write(b"not an elf")
    jb = run_json("heap_triage.py", "--file", bad, expect=2)
    assert jb["ok"] is False and "ELF" in jb["error"], jb
    jm = run_json("heap_triage.py", "--file", os.path.join(TMP, "elf", "missing"), expect=2)
    assert jm["ok"] is False, jm


def test_heap_planner_auto_and_versions():
    j = run_json("heap_planner.py", "--technique", "auto", "--libc-version", "2.31", "--ops", "add,edit,free,show")
    assert j["ok"] and j["technique"] == "tcache_poison" and j["target"] == "__free_hook", j
    assert j["libc"]["features"]["safe_linking"] is False and j["libc"]["features"]["hooks_available"] is True, j["libc"]
    detail = " ".join(s["title"] + " " + s["detail"] for s in j["steps"])
    assert "两次 malloc" in detail and "__free_hook" in detail, detail
    assert any("16 字节对齐" in p for p in j["pitfalls"]), j["pitfalls"]

    j35 = run_json("heap_planner.py", "--technique", "auto", "--libc-version", "2.35", "--ops", "add,edit,free,show")
    assert j35["technique"] == "tcache_poison" and j35["target"] == "stdout", j35
    assert j35["libc"]["features"]["safe_linking"] is True and j35["libc"]["features"]["hooks_available"] is False, j35["libc"]
    d35 = " ".join(s["title"] + " " + s["detail"] for s in j35["steps"])
    assert "safe-linking" in d35 and "FSOP" in d35, d35
    assert "fsop" in j35["alternatives"], j35["alternatives"]

    ju = run_json("heap_planner.py", "--technique", "auto", "--libc-version", "2.31", "--ops", "add,free,show")
    assert ju["technique"] == "unsorted_leak" and ju["target"] == "libc_leak", ju
    du = " ".join(s["detail"] for s in ju["steps"])
    assert "main_arena" in du and "0x60" in du, du
    assert len(ju["steps"]) >= 4, ju["steps"]

    jf = run_json("heap_planner.py", "--technique", "fsop", "--libc-version", "2.35")
    assert jf["target"] == "stdout" and jf["libc"]["features"]["hooks_available"] is False, jf
    df = " ".join(s["detail"] for s in jf["steps"])
    assert "_IO_wfile_jumps" in df and "_IO_2_1_stdout_" in df, df

    jbad = run_json("heap_planner.py", "--technique", "nope", expect=2)
    assert jbad["ok"] is False and "不支持" in jbad["error"], jbad
    out = run("heap_planner.py", "--technique", "tcache_poison", "--libc-version", "2.31")
    assert "HeapPlanner" in out and "1. " in out and "坑点" in out, out


def test_safe_link_encode_decode_roundtrip():
    addr = "0x5555555592a0"
    target = "0x7ffff7dd1b28"
    enc = run_json("safe_link_calc.py", "--mode", "encode", "--addr", addr, "--target", target)
    expected = int(target, 0) ^ (int(addr, 0) >> 12)
    assert enc["ok"] and int(enc["encoded"], 16) == expected, enc
    dec = run_json("safe_link_calc.py", "--mode", "decode", "--addr", addr, "--value", enc["encoded"])
    assert int(dec["decoded"], 16) == int(target, 0), dec
    off = run_json("safe_link_calc.py", "--mode", "encode", "--addr", addr, "--target", target, "--safe-linking", "off")
    assert int(off["encoded"], 16) == int(target, 0), off
    offd = run_json("safe_link_calc.py", "--mode", "decode", "--addr", addr, "--value", "0x1234", "--safe-linking", "off")
    assert int(offd["decoded"], 16) == 0x1234, offd
    # 32 位掩码
    enc32 = run_json("safe_link_calc.py", "--mode", "encode", "--addr", "0x56555900", "--target", "0xdeadbeef", "--bits", "32")
    assert int(enc32["encoded"], 16) == (0xDEADBEEF ^ (0x56555900 >> 12)), enc32
    bad = run_json("safe_link_calc.py", "--mode", "encode", "--addr", addr, expect=2)
    assert bad["ok"] is False and "target" in bad["error"], bad
    out = run("safe_link_calc.py", "--mode", "encode", "--addr", addr, "--target", target)
    assert "safe-linking" in out and "0x" in out, out


def test_heap_template_compiles_all_techniques():
    for tech in ("tcache_poison", "fastbin_dup", "unsorted_leak", "uaf", "house_of_force", "fsop", "largebin_attack"):
        j = run_json("heap_template.py", "--technique", tech, "--host", "10.0.0.5", "--port", "1337", "--libc-version", "2.31")
        assert j["ok"] and j["technique"] == tech and j["host"] == "10.0.0.5" and j["port"] == 1337, (tech, j)
        tpl = j["template"]
        compile(tpl, "exp_%s.py" % tech, "exec")
        for token in ("from pwn import *", "TECHNIQUE = '%s'" % tech, "HOST, PORT = '10.0.0.5', 1337",
                      "def encode_fd(target, fd_addr):", "def start():", "p.interactive()"):
            assert token in tpl, (tech, token)
    j31 = run_json("heap_template.py", "--technique", "tcache_poison", "--libc-version", "2.31")
    assert "SAFE_LINKING = False" in j31["template"] and "HOOKS_AVAILABLE = True" in j31["template"], j31["template"][:1200]
    j35 = run_json("heap_template.py", "--technique", "tcache_poison", "--libc-version", "2.35")
    assert "SAFE_LINKING = True" in j35["template"] and "HOOKS_AVAILABLE = False" in j35["template"], j35["template"][:1200]
    assert any("__free_hook" in n for n in j35["notes"]), j35["notes"]
    jbad = run_json("heap_template.py", "--technique", "bogus", expect=2)
    assert jbad["ok"] is False and "不支持" in jbad["error"], jbad
    # i386 / 32-bit
    j32 = run_json("heap_template.py", "--technique", "fastbin_dup", "--arch", "i386")
    assert "context.arch = 'i386'" in j32["template"], j32["template"][:400]
    out = run("heap_template.py", "--technique", "uaf")
    assert "from pwn import *" in out and "UAF" in out, out[:300]


def test_all_heap_scripts_help_has_json():
    for s in ("heap_triage.py", "heap_planner.py", "heap_template.py", "safe_link_calc.py"):
        out = run(s, "--help")
        assert "--json" in out and "usage" in out.lower(), (s, out[:200])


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
