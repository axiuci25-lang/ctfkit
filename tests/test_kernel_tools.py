#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_kernel_tools.py — 第 14 轮 内核方向 4 个脚本的行为测试（elf_sections / protect_check / gadget_scan / modinfo）。
测试内用 struct 现拼最小 ELF64（含 .shstrtab/.symtab/.modinfo），不依赖系统编译器。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-kernel-")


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


def write(name, data):
    p = tmp(name)
    open(p, "wb").write(data)
    return p


def make_symtab(syms):
    """syms: [(name, value, size, st_type 1=OBJ 2=FUNC)] → (symtab_bytes, strtab_bytes)；首项为全 0 空符号。"""
    strtab = b"\x00"
    ents = [b"\x00" * 24]
    for name, val, size, typ in syms:
        noff = len(strtab)
        strtab += name.encode() + b"\x00"
        ents.append(struct.pack("<IBBHQQ", noff, (1 << 4) | typ, 0, 1, val, size))
    return b"".join(ents), strtab


def make_elf64(specs, e_type=2, machine=62, entry=0x400000):
    """specs: [{name,type,data,link(可选,段名),entsize,addr}] → ELF64 LE 字节串（自动加 null 段与 .shstrtab）。"""
    shstr = bytearray(b"\x00")
    nameoff = {"": 0}
    for sp in specs + [{"name": ".shstrtab", "type": 3, "data": b""}]:
        if sp["name"] not in nameoff:
            nameoff[sp["name"]] = len(shstr)
            shstr += sp["name"].encode() + b"\x00"
    secs = [{"name": "", "type": 0, "data": b"", "link": 0, "entsize": 0, "addr": 0}]
    secs += [dict(s) for s in specs]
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
        size = 0 if s["type"] == 8 else len(s.get("data", b""))
        blob += struct.pack("<IIQQQQIIQQ", nameoff.get(s["name"], 0), s["type"], 0, s.get("addr", 0), s.get("offset", 0), size, link, 0, 8, s.get("entsize", 0))
    eh = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIQQQIHHHHHH", e_type, machine, 1, entry, 0, shoff, 0, 64, 56, 0, 64, len(secs), len(secs) - 1)
    blob[0:64] = eh
    return bytes(blob)


def vmlinux_bytes():
    symtab, strtab = make_symtab([
        ("commit_creds", 0xffffffff81012340, 32, 2),
        ("prepare_kernel_cred", 0xffffffff81012400, 48, 2),
        ("modprobe_path", 0xffffffff8203a1c0, 256, 1),
        ("init_task", 0xffffffff8202a940, 0, 1),
    ])
    return make_elf64([
        {"name": ".text", "type": 1, "data": b"\x90" * 64, "addr": 0xffffffff81000000},
        {"name": ".init.text", "type": 1, "data": b"\xc3" * 16, "addr": 0xffffffff81001000},
        {"name": ".rodata", "type": 1, "data": b"\x00" * 32, "addr": 0xffffffff82000000},
        {"name": ".strtab", "type": 3, "data": strtab},
        {"name": ".symtab", "type": 2, "data": symtab, "link": ".strtab", "entsize": 24},
    ])


def test_elf_sections():
    p = write("vmlinux", vmlinux_bytes())
    j = run_json("kernel/elf_sections.py", "--file", p, "--symbols", "commit_creds;prepare_kernel_cred;modprobe_path;kallsyms_lookup_name")
    assert j["ok"] and j["class"] == 64 and j["machine"] == "x86-64" and j["type"].startswith("EXEC"), j
    assert j["section_count"] == 7 and j["symbols_total"] == 4, (j["section_count"], j["symbols_total"])
    f = j["symbols_found"]
    assert f["commit_creds"] == "0xffffffff81012340" and f["prepare_kernel_cred"] == "0xffffffff81012400", f
    assert f["modprobe_path"] == "0xffffffff8203a1c0" and j["not_found"] == ["kallsyms_lookup_name"], (f, j["not_found"])
    j2 = run_json("kernel/elf_sections.py", "--file", p, "--grep", ".text")
    names = [s["name"] for s in j2["sections"]]
    assert names == [".text", ".init.text"], names
    code, out, _ = run("kernel/elf_sections.py", "--file", write("not_elf.bin", b"hello world" * 10))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("kernel/elf_sections.py", "--file", tmp("missing.elf"))[0] == 2


def test_protect_check():
    cfg = write("kernel.config", (
        "CONFIG_RANDOMIZE_BASE=y\n# CONFIG_X86_SMAP is not set\nCONFIG_X86_SMEP=y\nCONFIG_PAGE_TABLE_ISOLATION=y\n"
        "CONFIG_STACKPROTECTOR=y\nCONFIG_STATIC_USERMODEHELPER=y\n# CONFIG_KALLSYMS is not set\n").encode())
    j = run_json("kernel/protect_check.py", "--config", cfg, "--cmdline", "console=ttyS0 nokaslr")
    st = {i["key"]: i["state"] for i in j["items"]}
    assert j["ok"] and j["config_loaded"] is True, j
    assert st["kaslr"] == "cmdline-off" and st["smep"] == "on" and st["smap"] == "off", st
    assert st["kpti"] == "on" and st["stack_canary"] == "on" and st["static_umh"] == "on" and st["kallsyms"] == "off", st
    assert {w["key"] for w in j["weaknesses"]} == {"kaslr", "smap"}, j["weaknesses"]
    assert j["enabled_count"] == 4 and j["known_count"] == 7 and j["unknown"] == ["slab_rand"], (j["enabled_count"], j["known_count"], j["unknown"])
    j2 = run_json("kernel/protect_check.py", "--cmdline", "nosmep nosmap pti=off")
    st2 = {i["key"]: i["state"] for i in j2["items"]}
    assert j2["config_loaded"] is False and st2["smep"] == "cmdline-off" and st2["kpti"] == "cmdline-off" and st2["kaslr"] == "unknown", st2
    assert {w["key"] for w in j2["weaknesses"]} == {"smep", "smap", "kpti"}, j2["weaknesses"]
    assert run("kernel/protect_check.py")[0] == 2
    assert run("kernel/protect_check.py", "--config", tmp("no_such_config"))[0] == 2


def test_gadget_scan():
    data = b"\x90" * 4 + b"\x5f\xc3" + b"\x90" * 10 + b"\x5f\xc3" + b"\x0f\x01\xf8\xc3" + b"\x48\xcf"
    p = write("gad.bin", data)
    j = run_json("kernel/gadget_scan.py", "--file", p)
    assert j["ok"] and j["counts"]["pop rdi; ret"] == 2 and j["counts"]["swapgs; ret"] == 1 and j["counts"]["iretq"] == 1, j["counts"]
    pr = [g for g in j["gadgets"] if g["name"] == "pop rdi; ret"]
    assert [g["offset"] for g in pr] == [4, 16], pr
    j2 = run_json("kernel/gadget_scan.py", "--file", p, "--base", "0xffffffff81000000")
    pr2 = [g for g in j2["gadgets"] if g["name"] == "pop rdi; ret"]
    assert pr2[0]["vaddr"] == "0xffffffff81000004", pr2
    j3 = run_json("kernel/gadget_scan.py", "--file", p, "--only", "swapgs;iretq")
    assert {g["name"] for g in j3["gadgets"]} == {"swapgs; ret", "iretq"}, j3["gadgets"]
    assert run("kernel/gadget_scan.py", "--file", p, "--base", "nothex")[0] == 2
    assert run("kernel/gadget_scan.py", "--file", tmp("missing.bin"))[0] == 2


def test_modinfo():
    modinfo = (b"license=GPL\x00author=axiuci\x00description=test driver\x00"
               b"vermagic=6.6.0-generic SMP mod_unload modversions \x00depends=\x00"
               b"parm=buf_size:size of buffer\x00parmtype=buf_size:int\x00alias=char-major-10-200\x00")
    ko = make_elf64([
        {"name": ".text", "type": 1, "data": b"\x90" * 16},
        {"name": ".modinfo", "type": 1, "data": modinfo},
        {"name": ".gnu.linkonce.this_module", "type": 1, "data": b"\x00" * 64},
    ], e_type=1)
    p = write("vuln.ko", ko)
    j = run_json("kernel/modinfo.py", "--file", p)
    assert j["ok"] and j["is_module"] is True and j["has_this_module"] is True, j
    assert j["license"] == "GPL" and j["author"] == "axiuci" and j["description"] == "test driver", j
    assert "6.6.0-generic" in j["vermagic"] and j["depends"] == "", j
    assert j["params"] == [{"name": "buf_size", "type": "int", "desc": "size of buffer"}], j["params"]
    assert j["aliases"] == ["char-major-10-200"], j["aliases"]
    plain = write("normal.elf", vmlinux_bytes())
    j2 = run_json("kernel/modinfo.py", "--file", plain)
    assert j2["ok"] and j2["is_module"] is False, j2
    code, out, _ = run("kernel/modinfo.py", "--file", write("packed.ko.xz", b"\xfd7zXZ\x00" + b"\x00" * 16))
    j3 = json.loads(out)
    assert code == 1 and j3["ok"] is False and "xz" in j3["error"], j3
    code, out, _ = run("kernel/modinfo.py", "--file", write("readme.txt", b"not an elf"))
    assert code == 1 and json.loads(out)["ok"] is False


def test_kernel_help():
    for s in ("elf_sections", "protect_check", "gadget_scan", "modinfo"):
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