#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r16_recipes.py — 第 16 轮：7 个新方向一键配方（traffic/forensics/kernel）的列表与真实执行测试。"""
import io
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r16-recipes-")


def run(script, *args, with_json=True, timeout=180):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-500:], err[-300:])
    return json.loads(out)


def tmp(name):
    return os.path.join(TMP, name)


def tcp_pkt(payload):
    eth = b"\x00" * 12 + b"\x08\x00"
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0, socket.inet_aton("10.0.0.1"), socket.inet_aton("10.0.0.2"))
    tcp = struct.pack(">HHIIBBHHH", 44444, 80, 1, 0, 0x50, 0x18, 1024, 0, 0)
    return eth + ip + tcp + payload


def write_pcap(name, pkts):
    path = tmp(name)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, b in enumerate(pkts):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(b), len(b)))
            f.write(b)
    return path


def make_ko():
    strtab = b"\x00copy_from_user\x00prepare_kernel_cred\x00"
    symtab = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 17, (1 << 4) | 2, 0, 0, 0, 0)
    modinfo = b"license=GPL\x00author=axiuci\x00description=recipe test\x00vermagic=6.6.0-test SMP mod_unload \x00depends=\x00"
    specs = [{"name": ".text", "type": 1, "data": b"\x90" * 16 + b"\x5f\xc3"},
             {"name": ".strtab", "type": 3, "data": strtab},
             {"name": ".symtab", "type": 2, "data": symtab, "link": ".strtab", "entsize": 24},
             {"name": ".modinfo", "type": 1, "data": modinfo},
             {"name": ".gnu.linkonce.this_module", "type": 1, "data": b"\x00" * 32}]
    shstr = bytearray(b"\x00"); nameoff = {"": 0}
    for sp in specs + [{"name": ".shstrtab", "type": 3, "data": b""}]:
        if sp["name"] not in nameoff:
            nameoff[sp["name"]] = len(shstr); shstr += sp["name"].encode() + b"\x00"
    secs = [{"name": "", "type": 0, "data": b"", "link": 0, "entsize": 0, "addr": 0}] + [dict(s) for s in specs]
    secs.append({"name": ".shstrtab", "type": 3, "data": bytes(shstr), "link": 0, "entsize": 0, "addr": 0})
    idx = {s["name"]: i for i, s in enumerate(secs) if s["name"]}
    blob = bytearray(64)
    for i, s in enumerate(secs):
        if i == 0:
            continue
        while len(blob) % 8:
            blob += b"\x00"
        s["offset"] = len(blob); blob += s.get("data", b"")
    while len(blob) % 8:
        blob += b"\x00"
    shoff = len(blob)
    for s in secs:
        link = idx[s["link"]] if isinstance(s.get("link", 0), str) else s.get("link", 0)
        blob += struct.pack("<IIQQQQIIQQ", nameoff.get(s["name"], 0), s["type"], 0, s.get("addr", 0), s.get("offset", 0), len(s.get("data", b"")), link, 0, 8, s.get("entsize", 0))
    blob[0:64] = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64, len(secs), len(secs) - 1)
    return bytes(blob)


def test_recipe_list_has_13():
    # 第 20 轮起配方总数 13 → 19（新增 6 个：misc_stego / crypto_rsa / pwn_binary / ai_output_audit / forensics_log / kernel_banner）
    j = run_json("automation/recipe_list.py")
    assert j["ok"] and j["count"] == 23 and j["bad"] == [], (j["count"], j["bad"])  # 第 23 轮 19 → 21；第 28 轮 21 → 23（+watch_url_triage / watch_full_triage）
    names = {r["name"] for r in j["recipes"]}
    for want in ("traffic_pcap_triage", "traffic_file_restore", "forensics_dir_triage", "forensics_zip_triage",
                 "forensics_lnk_triage", "kernel_triage", "kernel_protect_plan"):
        assert want in names, want
    cats = {r["name"]: r["category"] for r in j["recipes"]}
    assert cats["traffic_pcap_triage"] == "traffic" and cats["kernel_triage"] == "kernel" and cats["kernel_protect_plan"] == "kernel", cats
    assert all(r["steps"] > 0 and r["vars"] for r in j["recipes"]), j["recipes"]


def test_recipe_traffic_pcap_triage():
    p = write_pcap("triage.pcap", [tcp_pkt(b"GET /shell.php?cmd=system('id') HTTP/1.1\r\nHost: t.local\r\n\r\n")])
    j = run_json("automation/recipe_run.py", "--recipe", "traffic_pcap_triage", "--vars", "file=%s" % p)
    assert j["ok"] is True and j["total"] == 6 and j["passed"] == 6, j
    assert [s["tool"] for s in j["steps"]] == ["traffic_pcap_summary", "traffic_http_extract", "traffic_dns_extract",
                                                "traffic_webshell_analyze", "traffic_http_pairs", "traffic_icmp_extract"], j["steps"]


def test_recipe_traffic_file_restore():
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("a.txt", "flag{restore}")
    p = write_pcap("restore.pcap", [tcp_pkt(b"HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: 1\r\n\r\n" + z.getvalue())])
    out = tmp("restored_out")
    j = run_json("automation/recipe_run.py", "--recipe", "traffic_file_restore", "--vars", "file=%s; out=%s" % (p, out))
    assert j["ok"] is True and j["passed"] == 2, j
    assert os.path.isdir(out) and len(os.listdir(out)) >= 1, os.listdir(out)


def test_recipe_forensics():
    d = tmp("evid"); os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "note.txt"), "w").write("hello evidence\n" * 3)
    open(os.path.join(d, "real.pdf"), "wb").write(b"%PDF-1.4\n%%EOF")
    j = run_json("automation/recipe_run.py", "--recipe", "forensics_dir_triage", "--vars", "dir=%s" % d)
    assert j["ok"] is True and j["passed"] == 2, j
    zb = io.BytesIO()
    with zipfile.ZipFile(zb, "w") as zf2:
        zf2.writestr("a.txt", "flag{zip_triage}")
    zp = tmp("chal.zip"); open(zp, "wb").write(zb.getvalue())
    j2 = run_json("automation/recipe_run.py", "--recipe", "forensics_zip_triage", "--vars", "file=%s" % zp)
    assert j2["ok"] is True and j2["passed"] == 2, j2
    j3 = run_json("automation/recipe_run.py", "--recipe", "forensics_lnk_triage", "--vars", "file=%s" % tp_lnk())
    assert j3["ok"] is True and j3["passed"] == 1, j3


def tp_lnk():
    p = tmp("a.lnk")
    flags = 0x80 | 0x04  # IsUnicode | HasName
    hdr = struct.pack("<I", 0x4C) + b"\x01\x14\x02\x00" + b"\x00" * 12 + struct.pack("<II", flags, 0x20) + b"\x00" * 24 + b"\x00" * 16
    hdr = hdr.ljust(0x4C, b"\x00")
    nm = "Hi"
    open(p, "wb").write(hdr + struct.pack("<H", len(nm)) + nm.encode("utf-16-le"))
    return p


def test_recipe_kernel():
    ko = tmp("vuln.ko"); open(ko, "wb").write(make_ko())
    j = run_json("automation/recipe_run.py", "--recipe", "kernel_triage", "--vars", "file=%s" % ko)
    assert j["ok"] is True and j["total"] == 5 and j["passed"] == 5, j
    assert [s["tool"] for s in j["steps"]] == ["kernel_modinfo", "kernel_module_syms", "kernel_reloc_scan", "kernel_elf_sections", "kernel_gadget_scan"], j["steps"]
    cfg = tmp("kernel.config")
    open(cfg, "w").write("CONFIG_RANDOMIZE_BASE=y\nCONFIG_X86_SMEP=y\n# CONFIG_X86_SMAP is not set\nCONFIG_PAGE_TABLE_ISOLATION=y\n")
    j2 = run_json("automation/recipe_run.py", "--recipe", "kernel_protect_plan",
                  "--vars", "config=%s; vuln=stack-overflow; smep=on; smap=off; kpti=on; kaslr=on" % cfg)
    assert j2["ok"] is True and j2["passed"] == 2, j2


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