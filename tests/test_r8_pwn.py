#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r8_pwn.py — 第 8 轮 Pwn 扩展 5 个脚本行为测试（elf_got_symbols / ret2libc_helper / rop_chain_builder / fmt_write_template / shellcode_lib）。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r8-pwn-")


def run(script, *args, timeout=120):
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args, "--json")
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def tmp(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def make_elf():
    shstr = b"\x00.shstrtab\x00.dynstr\x00.dynsym\x00.rela.plt\x00"
    o_shstr, o_dynstr, o_dynsym, o_rela = 1, shstr.index(b".dynstr"), shstr.index(b".dynsym"), shstr.index(b".rela.plt")
    dynstr = b"\x00system\x00"
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)   # st_name=1 → "system"（0 是空串，和真实 ELF 一致）
    rela = struct.pack("<QQq", 0x404018, (1 << 32) | 7, 0)
    ehsize = 64
    off_shstr = ehsize
    off_dynstr = off_shstr + len(shstr)
    off_dynsym = off_dynstr + len(dynstr)
    off_rela = off_dynsym + len(dynsym)
    off_sh = (off_rela + len(rela) + 7) & ~7
    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 3, 0x3E, 1, 0, 0, off_sh, 0, ehsize, 0, 0, 64, 5, 1)

    def sh(name, typ, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name, typ, 0, 0, off, size, link, 0, 1, entsize)

    secs = b"\x00" * 64
    secs += sh(o_shstr, 3, off_shstr, len(shstr))
    secs += sh(o_dynstr, 3, off_dynstr, len(dynstr))
    secs += sh(o_dynsym, 11, off_dynsym, len(dynsym), link=2, entsize=24)
    secs += sh(o_rela, 4, off_rela, len(rela), link=3, entsize=24)
    body = bytes(ehdr) + shstr + dynstr + dynsym + rela
    body += b"\x00" * (off_sh - len(body))
    return body + secs


def test_pwn_elf_got_symbols():
    p = tmp("pwn/chall.elf")
    open(p, "wb").write(make_elf())
    j = run_json("pwn/elf_got_symbols.py", "--file", p)
    assert j["got_map"].get("system") == 0x404018, j
    rc = run_json("pwn/elf_got_symbols.py", "--file", p, "--filter", "sys")
    assert any(r["name"] == "system" and r["got"] == 0x404018 for r in rc["relocations"]), rc
    r0 = run_json("pwn/elf_got_symbols.py", "--file", p, "--filter", "puts")
    assert r0["relocations"] == []
    bad = tmp("pwn/no.elf")
    open(bad, "wb").write(b"nope")
    code, _, _ = run("pwn/elf_got_symbols.py", "--file", bad)
    assert code == 2


def test_pwn_ret2libc_helper():
    j = run_json("pwn/ret2libc_helper.py", "--base", "0x1000", "--system", "0x100", "--binsh", "0x200", "--pop-rdi", "0x300")
    assert j["addresses"] == {"system": 0x1100, "binsh": 0x1200, "pop_rdi": 0x1300, "ret": None}, j
    j2 = run_json("pwn/ret2libc_helper.py", "--leak", "0x1800", "--puts-off", "0x800", "--system", "0x100", "--binsh", "0x200")
    assert j2["base"] == 0x1000 and j2["addresses"]["system"] == 0x1100, j2
    code, _, _ = run("pwn/ret2libc_helper.py", "--system", "0x1")
    assert code == 2


def test_pwn_rop_chain_builder():
    j = run_json("pwn/rop_chain_builder.py", "--mode", "ret2libc64", "--offset", "8", "--pop-rdi", "0x401000", "--ret", "0x40100a", "--binsh", "0x100", "--system", "0x200")
    assert j["length"] == 8 + 4 * 8, j          # padding(8) + pop_rdi + ret + binsh + system
    assert j["hex"].startswith("41" * 8) and j["hex"].endswith(struct.pack("<Q", 0x200).hex()), j["hex"]
    assert [c["name"] for c in j["chain"]] == ["pop_rdi", "ret", "binsh", "system"], j["chain"]
    j32 = run_json("pwn/rop_chain_builder.py", "--mode", "ret2libc32", "--offset", "4", "--system", "0x1000", "--binsh", "0x2000", "--exit", "0x3000")
    assert j32["length"] == 4 + 12, j32
    assert j32["hex"] == "41" * 4 + struct.pack("<III", 0x1000, 0x3000, 0x2000).hex(), j32["hex"]
    code, _, _ = run("pwn/rop_chain_builder.py", "--mode", "ret2libc64", "--offset", "8")
    assert code == 2


def test_pwn_fmt_write_template():
    j = run_json("pwn/fmt_write_template.py", "--addr", "0x404018", "--value", "0x401186", "--offset", "6", "--bits", "64")
    assert j["addr_bytes_hex"] == struct.pack("<QQ", 0x404018, 0x40401A).hex(), j["addr_bytes_hex"]
    assert len(j["steps"]) == 2 and j["steps"][0]["pos"] == 6 and j["steps"][1]["pos"] == 7
    assert "$hn" in j["fmt"] and "6$hn" in j["fmt"] and "7$hn" in j["fmt"], j["fmt"]
    j2 = run_json("pwn/fmt_write_template.py", "--addr", "0x404018", "--value", "0x41", "--offset", "3", "--bits", "32")
    assert j2["addr_bytes_hex"] == struct.pack("<I", 0x404018).hex() and len(j2["steps"]) == 1, j2


def test_pwn_shellcode_lib():
    j = run_json("pwn/shellcode_lib.py", "--action", "list")
    assert len(j["items"]) == 5 and all(i["bytes"] == i["len_declared"] for i in j["items"]), j
    s = run_json("pwn/shellcode_lib.py", "--action", "show", "--name", "x64_execve_sh")
    assert s["bytes"] == 23 and s["hex"].startswith("4831") and s["escaped"].startswith("\\x48"), s


def test_pwn_new_scripts_help():
    for s in ("pwn/elf_got_symbols.py", "pwn/ret2libc_helper.py", "pwn/rop_chain_builder.py", "pwn/fmt_write_template.py", "pwn/shellcode_lib.py"):
        code, out, err = run(s, "--help")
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