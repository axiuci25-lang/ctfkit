#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_pwn_tools.py — Pwn 首批 5 个原创脚本的行为测试（只用标准库，subprocess 真跑脚本 + 现场造 ELF/二进制）。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PWN = os.path.join(ROOT, "scripts", "pwn")
TMP = tempfile.mkdtemp(prefix="ctfkit-pwn-test-")


def run(script, *args):
    p = subprocess.run([sys.executable, os.path.join(PWN, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args, "--json")
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def tmp_path(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


# ---------------------------------------------------------------- 造最小 ELF64 样本
def build_elf64(e_type=3, stack_flags=6, relro=True, bind_now=True, canary=True, fortify=False):
    """手工拼一个最小 ELF64：节头含 .dynstr/.dynsym/.dynamic/.shstrtab；程序头含 PT_LOAD/PT_GNU_STACK/(PT_GNU_RELRO)/PT_DYNAMIC。"""
    names = b"\x00.shstrtab\x00.dynstr\x00.dynsym\x00.dynamic\x00"
    dynstr = b"\x00__stack_chk_fail\x00puts\x00" + (b"__printf_chk\x00" if fortify else b"")
    syms = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    if canary:
        syms.append(struct.pack("<IBBHQQ", dynstr.index(b"__stack_chk_fail"), 0x12, 0, 0, 0, 0))
    syms.append(struct.pack("<IBBHQQ", dynstr.index(b"puts"), 0x12, 0, 0, 0, 0))
    if fortify:
        syms.append(struct.pack("<IBBHQQ", dynstr.index(b"__printf_chk"), 0x12, 0, 0, 0, 0))
    dynsym = b"".join(syms)
    dyn = struct.pack("<qQ", 30, 8 if bind_now else 0) + struct.pack("<qQ", 0, 0)

    nph = 2 + (1 if relro else 0) + 1  # PT_LOAD + PT_GNU_STACK + [RELRO] + PT_DYNAMIC
    phoff = 64
    data_off = phoff + nph * 56
    off_dynstr = data_off
    off_dynsym = off_dynstr + len(dynstr)
    off_dynamic = off_dynsym + len(dynsym)
    off_shstrtab = off_dynamic + len(dyn)
    shoff = off_shstrtab + len(names)
    shnum = 5
    total = shoff + shnum * 64

    # ELF header
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", e_type, 62, 1, 0x401000, phoff, shoff, 0, 64, 56, nph, 64, shnum, 4)
    phdrs = b""
    phdrs += struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)  # PT_LOAD RX
    phdrs += struct.pack("<IIQQQQQQ", 0x6474E551, stack_flags, 0, 0, 0, 0, 0, 0x10)       # PT_GNU_STACK
    if relro:
        phdrs += struct.pack("<IIQQQQQQ", 0x6474E552, 4, 0, 0x400000, 0x400000, 0x100, 0x100, 1)  # PT_GNU_RELRO
    phdrs += struct.pack("<IIQQQQQQ", 2, 6, off_dynamic, 0x400000 + off_dynamic, 0, len(dyn), len(dyn), 8)  # PT_DYNAMIC

    blobs = [dynstr, dynsym, dyn, names]

    def shdr(name_off, typ, flags, addr, off, size, link, info, align, entsize):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, link, info, align, entsize)

    shdrs = b""
    shdrs += b"\x00" * 64
    shdrs += shdr(names.index(b".dynstr"), 3, 2, 0, off_dynstr, len(dynstr), 0, 0, 1, 0)
    shdrs += shdr(names.index(b".dynsym"), 11, 2, 0, off_dynsym, len(dynsym), 1, 1, 8, 24)
    shdrs += shdr(names.index(b".dynamic"), 6, 3, 0, off_dynamic, len(dyn), 0, 0, 8, 16)
    shdrs += shdr(names.index(b".shstrtab"), 3, 0, 0, off_shstrtab, len(names), 0, 0, 1, 0)

    out = ehdr + phdrs + b"".join(blobs) + shdrs
    assert len(out) == total, (len(out), total)
    return out


def test_elf_checksec_hardened_pie():
    p = tmp_path("elf/hardened")
    open(p, "wb").write(build_elf64(e_type=3, stack_flags=6, relro=True, bind_now=True, canary=True, fortify=True))
    j = run_json("elf_checksec.py", "--file", p)
    assert j["arch"] == "amd64" and j["bits"] == 64 and j["endian"] == "little", j
    assert j["pie"] is True and "ET_DYN" in j["type"]
    assert j["nx"] is True and j["canary"] is True and j["fortify"] is True
    assert j["relro"] == "Full RELRO", j["relro"]
    code, out, _ = run("elf_checksec.py", "--file", p)
    assert code == 0 and "Full RELRO" in out and "Canary found" in out and "NX enabled" in out and "PIE enabled" in out, out


def test_elf_checksec_weak_exec_no_relro():
    p = tmp_path("elf/weak")
    open(p, "wb").write(build_elf64(e_type=2, stack_flags=7, relro=False, canary=False, fortify=False))
    j = run_json("elf_checksec.py", "--file", p)
    assert j["pie"] is False and "ET_EXEC" in j["type"], j
    assert j["nx"] is False and j["canary"] is False and j["fortify"] is False
    assert j["relro"] == "No RELRO", j["relro"]


def test_elf_checksec_partial_relro_and_rejects_non_elf():
    p = tmp_path("elf/partial")
    open(p, "wb").write(build_elf64(e_type=3, stack_flags=6, relro=True, bind_now=False, canary=False))
    j = run_json("elf_checksec.py", "--file", p)
    assert j["relro"] == "Partial RELRO", j["relro"]
    bad = tmp_path("elf/notelf")
    open(bad, "wb").write(b"MZ" + b"\x00" * 100)
    code, out, err = run("elf_checksec.py", "--file", bad)
    assert code == 2 and "不是 ELF" in (out + err), (code, out, err)
    code2, _, _ = run("elf_checksec.py", "--file", os.path.join(TMP, "elf", "missing"))
    assert code2 == 2


# ---------------------------------------------------------------- cyclic_tool
def test_cyclic_generate_and_uniqueness():
    j = run_json("cyclic_tool.py", "--length", "40")
    pat = j["pattern"]
    assert len(pat) == 40 and j["full_length"] == 26 ** 4 + 3, j
    grams = [pat[i:i + 4] for i in range(len(pat) - 3)]
    assert len(grams) == len(set(grams)) == 37, "4 字节片必须两两不同"
    assert set(pat) <= set("abcdefghijklmnopqrstuvwxyz")
    code, out, _ = run("cyclic_tool.py", "--length", "16")
    assert code == 0 and out.splitlines()[1] == pat[:16], out


def test_cyclic_offset_roundtrip_text_and_hex():
    pat = run_json("cyclic_tool.py", "--length", "200")["pattern"]
    sub = pat[48:52]
    j = run_json("cyclic_tool.py", "--offset", sub)
    assert j["offset"] == 48 and j["matched"] == sub, j
    # 小端十六进制值（崩溃时 RIP 显示的值）
    val = int.from_bytes(sub.encode(), "little")
    j2 = run_json("cyclic_tool.py", "--offset", hex(val))
    assert j2["offset"] == 48, j2
    # 64 位：高 4 字节是 0 的地址
    j4 = run_json("cyclic_tool.py", "--offset", "zz", expect=1)
    assert j4["ok"] is False, j4


def test_cyclic_offset_not_found_returns_1():
    code, out, err = run("cyclic_tool.py", "--offset", "0x7fffffffd000", "--json")
    # 0x7fffffffd000 的 4 字节小端 = 00 d0 ff ff 不在字母表里 → 找不到
    assert code == 1, (code, out, err)


# ---------------------------------------------------------------- overflow_template
def test_overflow_template_ret2text():
    j = run_json("overflow_template.py", "--host", "10.0.0.5", "--port", "1234", "--offset", "64")
    t = j["template"]
    assert j["ok"] and j["style"] == "ret2text" and j["offset"] == 64
    for token in ("from pwn import *", "import os", "context.arch = 'amd64'", "offset = 64", "HOST, PORT = '10.0.0.5', 1234",
                  "def start():", "flat({offset: [win]})", "p.interactive()"):
        assert token in t, token
    assert "cyclic(96)" in t


def test_overflow_template_ret2libc_and_i386_rejected():
    j = run_json("overflow_template.py", "--style", "ret2libc", "--offset", "40")
    t = j["template"]
    for token in ("pop rdi", "puts_plt = elf.plt['puts']", "libc.symbols['system']", "b'/bin/sh'", "payload2 = flat({offset: [ret, pop_rdi, binsh, system]})"):
        assert token in t, token
    code, out, _ = run("overflow_template.py", "--style", "ret2libc", "--arch", "i386", "--json")
    assert code == 2 and "i386" in out


# ---------------------------------------------------------------- fmt_offset
def test_fmt_offset_from_sample_32_and_64():
    j = run_json("fmt_offset.py", "--sample", "0x7ffd1234 0x1 0x41414141 0x0")
    assert j["result"]["offset"] == 3 and "AAAA" in j["result"]["marker"], j
    j2 = run_json("fmt_offset.py", "--sample", "0x7fff0000 0x4141414141414141 0x0")
    assert j2["result"]["offset"] == 2 and "64" in j2["result"]["marker"], j2
    # 高位非 0 的 0x41414141（比如 0x0000000041414141 或 0x7fff41414141）→ 低 32 位命中
    j3 = run_json("fmt_offset.py", "--sample", "0x1 0x2 0x7fff41414141 0x3")
    assert j3["result"]["offset"] == 3 and "低 32 位" in j3["result"]["marker"], j3


def test_fmt_offset_no_marker_and_probe_generation():
    code, out, _ = run("fmt_offset.py", "--sample", "0x7ffd1234 0x1 0x2", "--json")
    assert code == 1 and json.loads(out)["ok"] is False
    j = run_json("fmt_offset.py", "--count", "6")
    assert j["probe_plain"] == "%1$p.%2$p.%3$p.%4$p.%5$p.%6$p", j
    assert j["probe_marked"] == "AAAA." + j["probe_plain"]


# ---------------------------------------------------------------- rop_find
def test_rop_find_x64_scan():
    p = tmp_path("rop/x64.bin")
    data = b"\x90" * 8 + b"\x5f\xc3" + b"\x0f\x05\xc3" + b"\xc3"
    open(p, "wb").write(data)
    j = run_json("rop_find.py", "--file", p, "--arch", "x64")
    g = {x["gadget"]: x for x in j["gadgets"]}
    assert j["source"] == "builtin" and j["arch"] == "x64"
    assert g["pop rdi; ret"]["offset"] == 8 and g["pop rdi; ret"]["count"] == 1, g
    assert g["syscall; ret"]["offset"] == 10, g
    assert g["ret"]["offset"] == 9 and g["ret"]["count"] == 3, g  # 字节串里 c3 出现在偏移 9 / 12 / 13 三处
    assert j["total_hits"] == 1 + 3 + 1 + 1, j  # pop rdi; ret + ret×3 + syscall; ret + syscall


def test_rop_find_x86_scan_and_none_found():
    p = tmp_path("rop/x86.bin")
    open(p, "wb").write(b"\x58\xc3\xcd\x80\xc9\xc3")
    j = run_json("rop_find.py", "--file", p, "--arch", "x86")
    names = {x["gadget"] for x in j["gadgets"]}
    assert "pop eax; ret" in names and "int 0x80" in names and "leave; ret" in names, names
    p2 = tmp_path("rop/empty.bin")
    open(p2, "wb").write(b"\x00" * 64)
    j2 = run_json("rop_find.py", "--file", p2, "--arch", "x64")
    assert j2["gadgets"] == [] and j2["total_hits"] == 0
    code, _, _ = run("rop_find.py", "--file", os.path.join(TMP, "rop", "nope"))
    assert code == 2


def test_rop_find_auto_arch_from_elf():
    p = tmp_path("rop/elf_with_gadget")
    blob = bytearray(build_elf64())
    blob[64 + 56 * 0] = blob[64]  # 不动结构；直接在文件里塞一串 gadget 字节（在节头区之后加尾巴不影响 ELF 头解析）
    blob += b"\x5e\xc3"  # pop rsi; ret
    open(p, "wb").write(bytes(blob))
    j = run_json("rop_find.py", "--file", p)
    assert j["arch"] == "x64" and any(x["gadget"] == "pop rsi; ret" for x in j["gadgets"]), j


def test_all_pwn_scripts_help_and_json_flag():
    for s in ("elf_checksec.py", "cyclic_tool.py", "overflow_template.py", "fmt_offset.py", "rop_find.py"):
        code, out, err = run(s, "--help")
        assert code == 0 and "usage" in out.lower(), (s, code, out[:80], err[:200])
        assert "--json" in out, (s, "help 里没有 --json")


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