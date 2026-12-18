#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r15_kernel_tools.py — 第 15 轮 内核加深 4 个脚本的行为测试（ioctl_decode / ksym_from_log / exploit_plan / module_syms）。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r15-kernel-")


def run(script, *args, with_json=True, timeout=120):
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
    """syms: [(name, value, size, st_type, bind, shndx)] → (symtab_bytes, strtab_bytes)。"""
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
    secs = [{"name": "", "type": 0, "data": b"", "link": 0, "entsize": 0, "addr": 0}] + [dict(s) for s in specs]
    secs.append({"name": ".shstrtab", "type": 3, "data": bytes(shstr), "link": 0, "entsize": 0, "addr": 0})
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
        blob += struct.pack("<IIQQQQIIQQ", nameoff.get(s["name"], 0), s["type"], 0, s.get("addr", 0), s.get("offset", 0), len(s.get("data", b"")), link, 0, 8, s.get("entsize", 0))
    eh = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIQQQIHHHHHH", e_type, machine, 1, entry, 0, shoff, 0, 64, 56, 0, 64, len(secs), len(secs) - 1)
    blob[0:64] = eh
    return bytes(blob)


def test_ioctl_decode():
    j = run_json("kernel/ioctl_decode.py", "--cmd", "0x40041234")
    assert j["ok"] and j["mode"] == "decode" and j["dir"] == 1 and j["dir_short"] == "IOW" and j["size"] == 4, j
    assert j["type"] == "0x12" and j["nr"] == "0x34" and j["macro"] == "_IOW(0x12, 0x34, 4)", j
    assert j["cmd"] == "0x40041234", j
    j2 = run_json("kernel/ioctl_decode.py", "--cmd", "0x80089234")
    assert j2["dir_short"] == "IOR" and j2["size"] == 8 and j2["type"] == "0x92", j2
    j3 = run_json("kernel/ioctl_decode.py", "--cmd", "0xc0041234")
    assert j3["dir_short"] == "IOWR" and j3["macro"] == "_IOWR(0x12, 0x34, 4)", j3
    j4 = run_json("kernel/ioctl_decode.py", "--cmd", "0xab01")
    assert j4["dir"] == 0 and j4["dir_short"] == "IO" and j4["macro"] == "_IO(0xab, 0x01)", j4
    j5 = run_json("kernel/ioctl_decode.py", "--dir", "write", "--type", "0x12", "--nr", "0x34", "--size", "4")
    assert j5["mode"] == "encode" and j5["cmd"] == "0x40041234" and j5["macro"] == "_IOW(0x12, 0x34, 4)", j5
    j6 = run_json("kernel/ioctl_decode.py", "--dir", "read", "--type", "0x92", "--nr", "0x34", "--size", "8")
    assert j6["cmd"] == "0x80089234", j6
    assert run("kernel/ioctl_decode.py", "--cmd", "zzz")[0] == 2
    assert run("kernel/ioctl_decode.py")[0] == 2
    assert run("kernel/ioctl_decode.py", "--type", "0x12", "--nr", "0x34", "--size", "99999")[0] == 2


def test_ksym_from_log():
    text = "\n".join([
        "[   12.345678] BUG: unable to handle page fault for address: ffff888012345678",
        "[   12.345679] RIP: 0010:vuln_ioctl+0x4b/0x100",
        "[   12.345680] Code: 48 89 c7 e8 11 22 33 44 5f c3 <0f> 0b",
        "[   12.345681] RSP: 0018:ffffc9000000ff00 EFLAGS: 00010246",
        "[   12.345682] Call Trace:",
        "[   12.345683]  ? commit_creds+0x1a/0x2b0",
        "[   12.345684]  ? prepare_kernel_cred+0x20/0x120",
        "[   12.345685]  ? 0xffffffff81234567",
    ])
    p = tmp("oops.log")
    open(p, "w", encoding="utf-8").write(text)
    j = run_json("kernel/ksym_from_log.py", "--file", p)
    assert j["ok"] and j["rip"]["symbol"] == "vuln_ioctl" and j["rip"]["offset"] == "0x4b", j["rip"]
    names = [s["name"] for s in j["symbols"]]
    assert "vuln_ioctl" in names and "commit_creds" in names and "prepare_kernel_cred" in names, names
    assert "commit_creds" in j["unique_symbols"] and "prepare_kernel_cred" in j["unique_symbols"], j["unique_symbols"]
    assert "0xffffc9000000ff00" in j["addresses"] and "0xffffffff81234567" in j["addresses"], j["addresses"]
    assert any(a.startswith("0xffff8880") for a in j["addresses"]), j["addresses"]
    j2 = run_json("kernel/ksym_from_log.py", "--text", "[ 1.0] RIP: 0010:0xffffffff81234567")
    assert j2["rip"]["symbol"] == "" and j2["rip"]["addr"] == "0xffffffff81234567", j2["rip"]
    j3 = run_json("kernel/ksym_from_log.py", "--text", "nothing interesting here")
    assert j3["rip"] is None and j3["addresses"] == [], j3
    assert run("kernel/ksym_from_log.py", "--file", tmp("missing.log"))[0] == 2
    assert run("kernel/ksym_from_log.py")[0] != 0


def plan_map(j):
    return {p["name"]: p for p in j["paths"]}


def test_exploit_plan():
    j = run_json("kernel/exploit_plan.py", "--vuln", "stack-overflow", "--smep", "off", "--smap", "off", "--kpti", "off", "--kaslr", "off")
    paths = plan_map(j)
    assert len(j["paths"]) == 4, j["paths"]
    r2u = [p for p in j["paths"] if p["name"].startswith("ret2usr")][0]
    assert r2u["feasible"] == "yes" and r2u["blockers"] == [], r2u
    assert "ret2usr" in j["recommended"], j["recommended"]
    j2 = run_json("kernel/exploit_plan.py", "--vuln", "stack-overflow", "--smep", "on", "--smap", "on", "--kpti", "on", "--kaslr", "on")
    r2u2 = [p for p in j2["paths"] if p["name"].startswith("ret2usr")][0]
    assert r2u2["feasible"] == "no" and set(r2u2["blockers"]) == {"SMEP", "SMAP"}, r2u2
    rop = [p for p in j2["paths"] if "commit_creds" in p["name"]][0]
    assert rop["feasible"] == "yes" and any("swapgs" in s for s in rop["steps"]) and any("KPTI" in n for n in rop["notes"]), rop
    assert any("KASLR" in r for r in rop["requires"]), rop
    assert "commit_creds" in j2["recommended"] and "trampoline" in j2["recommended"], j2["recommended"]
    j3 = run_json("kernel/exploit_plan.py", "--vuln", "arb-write", "--smep", "on", "--smap", "on", "--kpti", "on", "--kaslr", "on", "--static-umh", "off")
    mod = [p for p in j3["paths"] if p["name"].startswith("modprobe_path")][0]
    assert mod["feasible"] == "yes", mod
    assert "modprobe_path" in j3["recommended"], j3["recommended"]
    j4 = run_json("kernel/exploit_plan.py", "--vuln", "arb-write", "--static-umh", "on")
    mod4 = [p for p in j4["paths"] if p["name"].startswith("modprobe_path")][0]
    assert mod4["feasible"] == "no" and mod4["blockers"], mod4
    j5 = run_json("kernel/exploit_plan.py")
    assert j5["ok"] and j5["state"]["vuln"] == "unknown", j5["state"]


def test_module_syms():
    symtab, strtab = make_symtab([
        ("copy_from_user", 0, 0, 2, 1, 0),          # UND GLOBAL FUNC
        ("prepare_kernel_cred", 0, 0, 2, 1, 0),     # UND GLOBAL FUNC
        ("vuln_ioctl", 0, 0x80, 2, 1, 1),           # 已定义 GLOBAL FUNC
        ("vuln_write", 0x80, 0x40, 2, 1, 1),
        ("local_helper", 0x100, 0x10, 2, 0, 1),     # LOCAL，不算导出
        ("buf", 0x2000, 0x100, 1, 1, 2),            # GLOBAL OBJECT
    ])
    ko = make_elf64([
        {"name": ".text", "type": 1, "data": b"\x90" * 0x200, "addr": 0},
        {"name": ".strtab", "type": 3, "data": strtab},
        {"name": ".symtab", "type": 2, "data": symtab, "link": ".strtab", "entsize": 24},
        {"name": "__ksymtab_strings", "type": 1, "data": b"vuln_ioctl\x00vuln_write\x00"},
    ])
    p = tmp("vuln.ko")
    open(p, "wb").write(ko)
    j = run_json("kernel/module_syms.py", "--file", p)
    assert j["ok"] and j["has_symtab"] is True and j["class_bits"] == 64, j
    assert j["symbols_total"] == 6, j["symbols_total"]
    assert j["imports"] == ["copy_from_user", "prepare_kernel_cred"], j["imports"]
    exp = {e["name"]: e for e in j["exports"]}
    assert set(exp) == {"vuln_ioctl", "vuln_write", "buf"}, set(exp)
    assert exp["vuln_write"]["addr"] == "0x80" and exp["buf"]["type"] == "OBJECT", exp
    assert "local_helper" not in exp, exp
    assert j["ksymtab_strings"] == ["vuln_ioctl", "vuln_write"], j["ksymtab_strings"]
    open(tmp("plain.bin"), "wb").write(b"not elf" * 12)
    code, out, _ = run("kernel/module_syms.py", "--file", tmp("plain.bin"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("kernel/module_syms.py", "--file", tmp("missing.ko"))[0] == 2


def test_r15_kernel_help():
    for s in ("ioctl_decode", "ksym_from_log", "exploit_plan", "module_syms"):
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