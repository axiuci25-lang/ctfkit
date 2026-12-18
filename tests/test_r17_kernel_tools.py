#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r17_kernel_tools.py — 第 17 轮 内核扩到 16：btf_dump / addr_calc / build_id / syscall_nr 行为测试。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r17-kernel-")


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def tmp(name):
    return os.path.join(TMP, name)


def make_btf():
    strs = b"\x00int\x00cred\x00uid\x00gid\x00task_struct\x00"

    def so(name):
        return strs.index(name.encode() + b"\x00")

    t = bytearray()
    # 1 INT "int" size=4
    t += struct.pack("<III", so("int"), (1 << 24) | 0, 4) + struct.pack("<I", 0)
    # 2 PTR -> 1
    t += struct.pack("<III", 0, (2 << 24) | 0, 1)
    # 3 STRUCT "cred" size=16 vlen=2: uid@0, gid@32bit
    t += struct.pack("<III", so("cred"), (4 << 24) | 2, 16) + struct.pack("<III", so("uid"), 1, 0) + struct.pack("<III", so("gid"), 1, 32)
    # 4 STRUCT "task_struct" size=64 vlen=1: cred(ptr)@byte 8
    t += struct.pack("<III", so("task_struct"), (4 << 24) | 1, 64) + struct.pack("<III", so("cred"), 2, 64)
    hdr = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(t), len(t), len(strs))
    return bytes(hdr + t + strs)


def make_elf64_with_section(sec_name, sec_data):
    shstr = b"\x00" + sec_name.encode() + b"\x00" + b".shstrtab\x00"
    noff = 1
    shstrtab_off = 64
    data_off = shstrtab_off + len(shstr)
    blob = bytearray(64) + shstr + sec_data
    while len(blob) % 8:
        blob += b"\x00"
    shoff = len(blob)
    secs = [
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", noff, 1, 0, 0, data_off, len(sec_data), 0, 0, 8, 0),
        struct.pack("<IIQQQQIIQQ", noff + len(sec_name) + 1, 3, 0, 0, shstrtab_off, len(shstr), 0, 0, 1, 0),
    ]
    blob += b"".join(secs)
    blob[0:64] = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64, 3, 2)
    return bytes(blob)


def test_btf_dump():
    btf = make_btf()
    p = tmp("vmlinux.btf")
    open(p, "wb").write(btf)
    j = run_json("kernel/btf_dump.py", "--file", p, "--grep", "cred")
    assert j["ok"] and j["version"] == 1 and j["type_count"] == 4, (j["version"], j["type_count"])
    assert j["kind_counts"].get("STRUCT") == 2 and j["kind_counts"].get("INT") == 1 and j["kind_counts"].get("PTR") == 1, j["kind_counts"]
    assert j["struct_count"] == 1, [s["name"] for s in j["structs"]]
    cred = j["structs"][0]
    assert cred["name"] == "cred" and cred["size"] == 16, cred
    assert [(m["name"], m["byte_offset"]) for m in cred["members"]] == [("uid", 0), ("gid", 4)], cred["members"]
    assert cred["members"][0]["type_id"] == 1 and cred["members"][1]["bit_offset"] == 32, cred["members"]
    j2 = run_json("kernel/btf_dump.py", "--file", p, "--grep", "task")
    ts = j2["structs"][0]
    assert ts["name"] == "task_struct" and ts["size"] == 64 and ts["members"][0]["byte_offset"] == 8, ts
    # 放进 ELF 的 .BTF 段也能解析
    pe = tmp("vmlinux.elf")
    open(pe, "wb").write(make_elf64_with_section(".BTF", btf))
    j3 = run_json("kernel/btf_dump.py", "--file", pe, "--grep", "cred")
    assert j3["ok"] and j3["structs"][0]["name"] == "cred", j3
    open(tmp("plain.bin"), "wb").write(b"not btf no elf" * 8)
    code, out, _ = run("kernel/btf_dump.py", "--file", tmp("plain.bin"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("kernel/btf_dump.py", "--file", tmp("missing.vmlinux"))[0] == 2


def test_addr_calc():
    j = run_json("kernel/addr_calc.py", "--base", "0xffffffff81000000", "--leak", "0xffffffff81a34567",
                 "--offsets", "commit_creds=0x12340;modprobe_path=0x1a3a1c0")
    assert j["ok"] and j["base"] == "0xffffffff81000000" and j["leak"] == "0xffffffff81a34567", j
    assert j["leak_offset"] == "0xa34567", j["leak_offset"]
    assert j["resolved"]["commit_creds"] == {"offset": "0x12340", "addr": "0xffffffff81012340"}, j["resolved"]
    assert j["resolved"]["modprobe_path"]["addr"] == "0xffffffff82a3a1c0", j["resolved"]
    j2 = run_json("kernel/addr_calc.py", "--base", "0xffffffff81000000", "--leak", "0xffffffff81000000")
    assert j2["leak_offset"] == "0x0" and j2["resolved"] == {}, j2
    j3 = run_json("kernel/addr_calc.py", "--base", "0xffffffff81000000", "--offsets", "a=0x10;bogus;c=0xzz")
    assert j3["bad_entries"] == ["bogus", "c=0xzz"] and j3["resolved"] == {"a": {"offset": "0x10", "addr": "0xffffffff81000010"}}, j3
    assert run("kernel/addr_calc.py", "--base", "nothex")[0] == 2
    assert run("kernel/addr_calc.py", "--base", "0x1000", "--leak", "zz")[0] == 2


def make_elf_with_gnu_note(desc: bytes):
    note = struct.pack("<III", 4, len(desc), 3) + b"GNU\x00" + desc + b"\x00" * ((4 - len(desc) % 4) % 4)
    eh = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 4, 0, 120, 0, 0, len(note), len(note), 4)
    return eh + ph + note


def test_build_id():
    desc = bytes.fromhex("0102030405060708090a0b0c0d0e0f1011121314")
    p = tmp("vuln.ko")
    open(p, "wb").write(make_elf_with_gnu_note(desc))
    j = run_json("kernel/build_id.py", "--file", p)
    assert j["ok"] and j["found"] is True and j["build_id"] == desc.hex(), j
    assert j["notes"] and j["notes"][0]["name"] == "GNU" and j["notes"][0]["type"] == 3, j["notes"]
    p2 = tmp("nonote.elf")
    open(p2, "wb").write(make_elf_with_gnu_note(desc)[:120])  # 截掉 note 内容只剩头
    j2 = run_json("kernel/build_id.py", "--file", p2)
    assert j2["ok"] and j2["found"] is False and j2["build_id"] == "", j2
    open(tmp("plain.bin"), "wb").write(b"not an elf" * 8)
    code, out, _ = run("kernel/build_id.py", "--file", tmp("plain.bin"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("kernel/build_id.py", "--file", tmp("missing.elf"))[0] == 2


def test_syscall_nr():
    j = run_json("kernel/syscall_nr.py", "--nr", "59")
    assert j["ok"] and j["nr"] == 59 and j["name"] == "execve" and j["hex"] == "0x3b", j
    j2 = run_json("kernel/syscall_nr.py", "--nr", "0x3b")
    assert j2["nr"] == 59 and j2["name"] == "execve", j2
    j3 = run_json("kernel/syscall_nr.py", "--name", "openat")
    assert j3["nr"] == 257 and j3["hex"] == "0x101", j3
    j4 = run_json("kernel/syscall_nr.py", "--name", "rt_sigreturn")
    assert j4["nr"] == 15, j4
    j5 = run_json("kernel/syscall_nr.py", "--list")
    assert j5["ok"] and j5["count"] >= 90 and j5["table"]["59"] == "execve", j5["count"]
    assert run("kernel/syscall_nr.py", "--nr", "99999")[0] == 1
    assert run("kernel/syscall_nr.py", "--name", "no_such_syscall")[0] == 1
    assert run("kernel/syscall_nr.py", "--nr", "abc")[0] == 2


def test_r17_kernel_help():
    for s in ("btf_dump", "addr_calc", "build_id", "syscall_nr"):
        code, out, err = run("kernel/%s.py" % s, "--help", with_json=False)
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, err[:200])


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