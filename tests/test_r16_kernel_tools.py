#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r16_kernel_tools.py — 第 16 轮 内核加深 4 个脚本的行为测试（chain_plan / reloc_scan / vmcoreinfo / seccomp_dump）。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r16-kernel-")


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


def make_symtab(syms):
    strtab = b"\x00"
    ents = [b"\x00" * 24]
    for name, val, size, typ, bind, shndx in syms:
        noff = len(strtab)
        strtab += name.encode() + b"\x00"
        ents.append(struct.pack("<IBBHQQ", noff, (bind << 4) | typ, 0, shndx, val, size))
    return b"".join(ents), strtab


def make_elf64(specs, e_type=1, machine=62, entry=0):
    shstr = bytearray(b"\x00")
    nameoff = {"": 0}
    for sp in specs + [{"name": ".shstrtab", "type": 3, "data": b""}]:
        if sp["name"] not in nameoff:
            nameoff[sp["name"]] = len(shstr)
            shstr += sp["name"].encode() + b"\x00"
    secs = [{"name": "", "type": 0, "data": b"", "link": 0, "entsize": 0, "addr": 0, "info": 0}] + [dict(s) for s in specs]
    for s in secs[1:]:
        s.setdefault("info", 0)
    secs.append({"name": ".shstrtab", "type": 3, "data": bytes(shstr), "link": 0, "entsize": 0, "addr": 0, "info": 0})
    idx = {s["name"]: i for i, s in enumerate(secs) if s["name"]}
    blob = bytearray(64)
    for i, s in enumerate(secs):
        if i == 0:
            continue
        while len(blob) % 8:
            blob += b"\x00"
        s["offset"] = len(blob)
        blob += s.get("data", b"")
    while len(blob) % 8:
        blob += b"\x00"
    shoff = len(blob)
    for s in secs:
        link = s.get("link", 0)
        link = idx[link] if isinstance(link, str) else link
        info = s.get("info", 0)
        info = idx[info] if isinstance(info, str) else info
        blob += struct.pack("<IIQQQQIIQQ", nameoff.get(s["name"], 0), s["type"], 0, s.get("addr", 0), s.get("offset", 0), len(s.get("data", b"")), link, info, 8, s.get("entsize", 0))
    eh = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIQQQIHHHHHH", e_type, machine, 1, entry, 0, shoff, 0, 64, 56, 0, 64, len(secs), len(secs) - 1)
    blob[0:64] = eh
    return bytes(blob)


def test_chain_plan():
    base = ["--pop-rdi", "0xffffffff81000100", "--mov-rdi-rax", "0xffffffff81000110",
            "--prepare-kernel-cred", "0xffffffff81012340", "--commit-creds", "0xffffffff81012400"]
    j = run_json("kernel/chain_plan.py", *base, "--kpti-trampoline", "0xffffffff81c00f00", "--user-rip", "0x401000", "--user-rsp", "0x7ffd0000")
    assert j["ok"] and j["mode"] == "kpti_trampoline" and j["qwords"] == 13, (j["mode"], j["qwords"])
    vals = [c["value"] for c in j["chain"]]
    assert vals[:6] == [0xffffffff81000100, 0, 0xffffffff81012340, 0xffffffff81000110, 0xffffffff81012400, 0xffffffff81c00f00], vals
    assert vals[6:8] == [0, 0] and vals[8] == 0x401000 and vals[9] == 0x33 and vals[10] == 0x202 and vals[11] == 0x7ffd0000 and vals[12] == 0x2b, vals
    assert len(j["hex_list"]) == 13 and j["hex_list"][5] == "0xffffffff81c00f00", j["hex_list"]
    j2 = run_json("kernel/chain_plan.py", *base, "--swapgs-ret", "0xffffffff81c00e00", "--iretq", "0xffffffff81000120", "--user-rip", "0x401000")
    assert j2["mode"] == "swapgs_iretq" and j2["qwords"] == 12, (j2["mode"], j2["qwords"])
    v2 = [c["value"] for c in j2["chain"]]
    assert v2[5] == 0xffffffff81c00e00 and v2[6] == 0xffffffff81000120 and v2[7] == 0x401000, v2
    j3 = run_json("kernel/chain_plan.py", *base)
    assert j3["mode"] == "rop_only" and j3["qwords"] == 5 and j3["chain"][-1]["value"] is None, j3
    assert run("kernel/chain_plan.py", *base, "--kpti-trampoline", "nothex")[0] == 2
    assert run("kernel/chain_plan.py", "--pop-rdi", "0x1")[0] == 2


def test_reloc_scan():
    symtab, strtab = make_symtab([
        ("prepare_kernel_cred", 0, 0, 2, 1, 0),
        ("commit_creds", 0, 0, 2, 1, 0),
        ("local_fn", 0, 16, 2, 0, 1),
    ])
    relas = struct.pack("<QQq", 4, (1 << 32) | 4, -4) + struct.pack("<QQq", 8, (2 << 32) | 2, -4)
    elf = make_elf64([
        {"name": ".text", "type": 1, "data": b"\x90" * 16},
        {"name": ".strtab", "type": 3, "data": strtab},
        {"name": ".symtab", "type": 2, "data": symtab, "link": ".strtab", "entsize": 24},
        {"name": ".rela.text", "type": 4, "data": relas, "link": ".symtab", "info": ".text", "entsize": 24},
    ])
    p = tmp("vuln.ko")
    open(p, "wb").write(elf)
    j = run_json("kernel/reloc_scan.py", "--file", p)
    assert j["ok"] and j["reloc_count"] == 2 and j["targets"] == ["commit_creds", "prepare_kernel_cred"], j
    r0 = j["relocs"][0]
    assert r0["section"] == ".rela.text" and r0["target_section"] == ".text" and r0["offset"] == "0x4", r0
    assert r0["type"] == "R_X86_64_PLT32" and r0["symbol"] == "prepare_kernel_cred" and r0["addend"] == -4, r0
    assert j["relocs"][1]["type"] == "R_X86_64_PC32" and j["relocs"][1]["symbol"] == "commit_creds", j["relocs"][1]
    j2 = run_json("kernel/reloc_scan.py", "--file", p, "--grep", "commit")
    assert j2["targets"] == ["commit_creds"] and len(j2["relocs"]) == 1, j2
    open(tmp("plain.bin"), "wb").write(b"not elf" * 10)
    code, out, _ = run("kernel/reloc_scan.py", "--file", tmp("plain.bin"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("kernel/reloc_scan.py", "--file", tmp("missing.ko"))[0] == 2


def make_vmcore(note_desc: bytes, include_note=True):
    desc = note_desc
    note = struct.pack("<III", 11, len(desc), 0) + b"VMCOREINFO\x00" + b"\x00" * ((4 - 11 % 4) % 4) + desc + b"\x00" * ((4 - len(desc) % 4) % 4)
    if not include_note:
        note = struct.pack("<III", 4, 4, 1) + b"NOTE" + b"\x00" * ((4 - 4 % 4) % 4) + b"abcd"
    eh = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIQQQIHHHHHH", 4, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    note_off = 64 + 56  # ehdr 之后紧跟 phdr(56B)，note 在 120
    ph = struct.pack("<IIQQQQQQ", 4, 0, note_off, 0, 0, len(note), len(note), 4)
    return eh + ph + note


def test_vmcoreinfo():
    desc = ("OSRELEASE=6.6.0-test\nPAGESIZE=4096\nSYMBOL(commit_creds)=0xffffffff81012340\n"
            "SYMBOL(prepare_kernel_cred)=0xffffffff81012400\nNUMBER(phys_base)=0x1000000\n").encode()
    p = tmp("vmcore")
    open(p, "wb").write(make_vmcore(desc))
    j = run_json("kernel/vmcoreinfo.py", "--file", p)
    assert j["ok"] and j["found"] is True, j
    assert j["info"]["OSRELEASE"] == "6.6.0-test" and j["info"]["PAGESIZE"] == "4096", j["info"]
    assert j["symbols"]["commit_creds"] == "0xffffffff81012340" and j["symbols"]["prepare_kernel_cred"] == "0xffffffff81012400", j["symbols"]
    assert j["numbers"]["phys_base"] == "0x1000000" and j["symbol_count"] == 2, j
    j2 = run_json("kernel/vmcoreinfo.py", "--file", p, "--grep", "commit")
    assert list(j2["symbols"]) == ["commit_creds"], j2["symbols"]
    p3 = tmp("nonote.elf")
    open(p3, "wb").write(make_vmcore(desc, include_note=False))
    j3 = run_json("kernel/vmcoreinfo.py", "--file", p3)
    assert j3["ok"] and j3["found"] is False and j3["symbols"] == {}, j3
    open(tmp("plain.bin"), "wb").write(b"not elf" * 10)
    code, out, _ = run("kernel/vmcoreinfo.py", "--file", tmp("plain.bin"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("kernel/vmcoreinfo.py", "--file", tmp("missing.vmcore"))[0] == 2


def test_seccomp_dump():
    insns = [(0x20, 0, 0, 4), (0x15, 1, 0, 0xc000003e), (0x06, 0, 0, 0), (0x20, 0, 0, 0), (0x15, 0, 1, 59),
             (0x06, 0, 0, 0x7fff0000), (0x06, 0, 0, 0x00050001), (0x06, 0, 0, 0x80000000)]
    raw = b"".join(struct.pack("<HBBI", *i) for i in insns)
    p = tmp("seccomp.bpf")
    open(p, "wb").write(raw)
    j = run_json("kernel/seccomp_dump.py", "--file", p)
    assert j["ok"] and j["insn_count"] == 8, j
    assert j["arch"] == "0xc000003e" and j["arch_name"] == "AUDIT_ARCH_X86_64", (j["arch"], j["arch_name"])
    assert j["syscalls"] == [{"insn": 4, "nr": 59, "name": "execve", "jt": 0, "jf": 1}], j["syscalls"]
    acts = j["actions"]
    assert acts.get("ALLOW") == 1 and acts.get("ERRNO(1)") == 1 and acts.get("KILL_PROCESS") == 1 and acts.get("KILL_THREAD") == 1, acts
    open(tmp("bad.bpf"), "wb").write(b"\x00" * 10)
    code, out, _ = run("kernel/seccomp_dump.py", "--file", tmp("bad.bpf"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("kernel/seccomp_dump.py", "--file", tmp("missing.bpf"))[0] == 2


def test_r16_kernel_help():
    for s in ("chain_plan", "reloc_scan", "vmcoreinfo", "seccomp_dump"):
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