#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r15_forensics_tools.py — 第 15 轮 取证加深 4 个脚本的行为测试（registry_parse / log_analyze / filetype_audit / lnk_parse）。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r15-forensics-")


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


def align8(b: bytes) -> bytes:
    return b + b"\x00" * ((8 - len(b) % 8) % 8)


def make_cell(body: bytes) -> bytes:
    """regf cell：i32 负长度（= 4 + 对齐后的 body 长度）+ body。"""
    pad = (8 - (len(body) + 4) % 8) % 8
    body = body + b"\x00" * pad
    return struct.pack("<i", -(len(body) + 4)) + body


def build_hive():
    """拼最小 regf hive：1 个 hbin，3 个已分配 cell：nk(Software) / vk(name=Flag, REG_SZ→外部数据) / data(UTF-16LE 'flag{reg}')。"""
    nk_body = bytearray(0x78)
    nk_body[0:2] = b"nk"
    struct.pack_into("<H", nk_body, 2, 0x20)  # KEY_COMP_NAME: ASCII 名字
    name = b"Software"
    struct.pack_into("<H", nk_body, 0x74, len(name))
    nk_body += name
    nk_cell = make_cell(bytes(nk_body))
    data_cell_body = "flag{reg}".encode("utf-16-le") + b"\x00\x00"
    data_cell = make_cell(data_cell_body)
    vk_body = bytearray(0x14)
    vk_body[0:2] = b"vk"
    vname = b"Flag"
    struct.pack_into("<H", vk_body, 2, len(vname))
    struct.pack_into("<I", vk_body, 12, 1)  # REG_SZ
    vk_body += vname
    # 计算绝对偏移：hbin @4096，cells 从 4096+0x20=4128 开始
    nk_at = 4128
    vk_at = nk_at + len(nk_cell)
    data_at = vk_at + ((len(vk_body) + 4 + 7) // 8) * 8
    vk_cell = bytearray(make_cell(bytes(vk_body)))
    # cell = 4 字节长度头 + body：vk 的 data_offset(body+8) 在 cell+12，data_size(body+4) 在 cell+8
    struct.pack_into("<I", vk_cell, 12, data_at)  # 真实 regf：data_offset 指向数据 cell 的起始（长度字段处），数据在 +4
    struct.pack_into("<I", vk_cell, 8, len(data_cell_body))
    hbin = bytearray(4096)
    hbin[0:4] = b"hbin"
    struct.pack_into("<I", hbin, 4, 0)
    struct.pack_into("<I", hbin, 8, 4096)
    cells = bytes(nk_cell) + bytes(vk_cell) + data_cell
    hbin[0x20:0x20 + len(cells)] = cells
    hdr = bytearray(4096)
    hdr[0:4] = b"regf"
    struct.pack_into("<II", hdr, 0x14, 1, 5)  # 版本 1.5
    struct.pack_into("<I", hdr, 0x24, 4128)
    struct.pack_into("<I", hdr, 0x28, 4096)
    return bytes(hdr) + bytes(hbin)


def test_registry_parse():
    p = tmp("SYSTEM")
    open(p, "wb").write(build_hive())
    j = run_json("forensics/registry_parse.py", "--file", p)
    assert j["ok"] and j["major"] == 1 and j["minor"] == 5 and j["root_off"] == 4128, j
    assert j["keys"] == ["Software"], j["keys"]
    assert j["value_count"] == 1 and j["values"][0]["name"] == "Flag" and j["values"][0]["type"] == "REG_SZ", j["values"]
    assert j["values"][0]["preview"] == "flag{reg}", j["values"]
    assert "flag{reg}" in j["flag_hits"], j["flag_hits"]
    open(tmp("not_hive.bin"), "wb").write(b"xxxx" * 8)
    code, out, _ = run("forensics/registry_parse.py", "--file", tmp("not_hive.bin"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("forensics/registry_parse.py", "--file", tmp("missing.dat"))[0] == 2


def test_log_analyze():
    log = "\n".join([
        '10.0.0.5 - - [17/Dec/2026:10:00:01 +0800] "GET /index.html HTTP/1.1" 200 1024',
        '10.0.0.5 - - [17/Dec/2026:10:00:02 +0800] "GET /index.html HTTP/1.1" 200 1024',
        '10.0.0.9 - - [17/Dec/2026:10:00:03 +0800] "GET /search?q=1%27%20union%20select%201,2,3-- HTTP/1.1" 200 333',
        '10.0.0.9 - - [17/Dec/2026:10:00:04 +0800] "GET /../../../etc/passwd HTTP/1.1" 403 10',
        '10.0.0.7 - - [17/Dec/2026:10:00:05 +0800] "GET /admin HTTP/1.1" 401 10',
        '10.0.0.7 - - [17/Dec/2026:10:00:06 +0800] "GET /admin HTTP/1.1" 401 10',
        '10.0.0.7 - - [17/Dec/2026:10:00:07 +0800] "POST /login HTTP/1.1" 200 20',
        'Dec 17 10:00:08 host sshd[1]: Failed password for root from 10.0.0.7 port 22 ssh2',
        '10.0.0.8 - - [17/Dec/2026:10:00:09 +0800] "GET /flag HTTP/1.1" 200 44',
    ]) + "\n"
    p = tmp("access.log")
    open(p, "w", encoding="utf-8").write(log)
    j = run_json("forensics/log_analyze.py", "--file", p)
    assert j["ok"] and j["lines"] == 9 and j["http_lines"] == 8, j
    assert j["status_counts"] == {"200": 5, "403": 1, "401": 2}, j["status_counts"]
    assert j["top_ips"][0]["k"] == "10.0.0.7" and j["top_ips"][0]["count"] == 3, j["top_ips"]
    assert j["reason_counts"].get("sqli") == 1 and j["reason_counts"].get("traversal") == 1 and j["reason_counts"].get("auth-fail") == 1, j["reason_counts"]
    assert j["reason_counts"].get("http-401") == 2 and j["reason_counts"].get("http-403") == 1, j["reason_counts"]
    assert j["fail_ips"][0]["count"] == 3, j["fail_ips"]
    j2 = run_json("forensics/log_analyze.py", "--file", p, "--grep", "flag")
    assert any("grep:flag" in s["reasons"] for s in j2["suspicious"]), j2["suspicious"]
    d = tmp("logdir"); os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "b.log"), "w").write(log)
    open(os.path.join(d, "note.txt"), "w").write("hello\n")
    j3 = run_json("forensics/log_analyze.py", "--dir", d)
    assert j3["files"] == 2 and j3["lines"] == 10, (j3["files"], j3["lines"])
    assert run("forensics/log_analyze.py")[0] == 2
    assert run("forensics/log_analyze.py", "--file", tmp("missing.log"))[0] == 2


def test_filetype_audit():
    d = tmp("audit"); os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "real.png"), "wb").write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    open(os.path.join(d, "fake.jpg"), "wb").write(b"PK\x03\x04" + b"\x00" * 40)  # 其实是 zip
    open(os.path.join(d, "note.txt"), "w").write("just some text\nline2\n")
    open(os.path.join(d, "fake.png"), "wb").write(b"this is actually plain text, not png!" * 4)
    open(os.path.join(d, "empty.bin"), "wb").write(b"")
    open(os.path.join(d, "invoice.pdf.exe"), "wb").write(b"MZ" + b"\x00" * 30)
    open(os.path.join(d, "real.pdf"), "wb").write(b"%PDF-1.4\n%%EOF")
    j = run_json("forensics/filetype_audit.py", "--dir", d)
    assert j["ok"] and j["count"] == 7, j
    mm = {m["path"]: m for m in j["mismatches"]}
    assert "fake.jpg" in mm and mm["fake.jpg"]["real"] == "zip" and mm["fake.jpg"]["expect"] == "jpg", mm
    assert "fake.png" in mm and mm["fake.png"]["real"] == "text", mm
    assert "real.png" not in mm and "real.pdf" not in mm and "note.txt" not in mm, mm
    assert j["double_ext"] == ["invoice.pdf.exe"], j["double_ext"]
    assert j["empty_files"] == ["empty.bin"], j["empty_files"]
    assert j["type_summary"].get("png") == 1 and j["type_summary"].get("zip") == 1, j["type_summary"]
    assert run("forensics/filetype_audit.py", "--dir", tmp("no_such_dir"))[0] == 2


def build_lnk():
    flags = 0x02 | 0x04 | 0x10 | 0x80  # HasLinkInfo | HasName | HasWorkingDir | IsUnicode
    hdr = struct.pack("<I", 0x4C) + b"\x01\x14\x02\x00" + b"\x00" * 12
    hdr += struct.pack("<II", flags, 0x20)
    hdr += struct.pack("<QQQ", 133500000000000000, 133500000100000000, 133500000200000000)
    hdr += struct.pack("<IiIHH", 1234, 0, 1, 0, 0)
    hdr = hdr.ljust(0x4C, b"\x00")
    lbp = b"C:\\Users\\victim\\secret.txt\x00"
    cps = b"\x00"
    vol = struct.pack("<IIII", 0x20, 3, 0x12345678, 0x10) + "C:\\".encode("utf-16-le") + b"\x00" * 8
    vol = vol.ljust(0x20, b"\x00")
    vol_off = 0x1C
    lbp_off = vol_off + len(vol)
    cps_off = lbp_off + len(lbp)
    li_size = cps_off + len(cps)
    linkinfo = struct.pack("<IIIIIII", li_size, 0x1C, 1, vol_off, lbp_off, 0, cps_off) + vol + lbp + cps

    def ustr(s):
        return struct.pack("<H", len(s)) + s.encode("utf-16-le")

    strings = ustr("MyShortcut") + ustr("C:\\work")
    return hdr + linkinfo + strings


def test_lnk_parse():
    p = tmp("suspicious.lnk")
    open(p, "wb").write(build_lnk())
    j = run_json("forensics/lnk_parse.py", "--file", p)
    assert j["ok"] and "HasLinkInfo" in j["flag_names"] and "IsUnicode" in j["flag_names"], j["flag_names"]
    assert j["target_path"] == "C:\\Users\\victim\\secret.txt", repr(j["target_path"])
    assert j["working_dir"] == "C:\\work" and j["description"] == "MyShortcut", j
    assert j["file_size"] == 1234 and j["times"]["created"].startswith("202"), j["times"]
    assert j["arguments"] == "" and j["relative_path"] == "", j
    open(tmp("not.lnk"), "wb").write(b"\x00" * 100)
    code, out, _ = run("forensics/lnk_parse.py", "--file", tmp("not.lnk"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("forensics/lnk_parse.py", "--file", tmp("missing.lnk"))[0] == 2


def test_r15_forensics_help():
    for s in ("registry_parse", "log_analyze", "filetype_audit", "lnk_parse"):
        code, out, err = run("forensics/%s.py" % s, "--help", with_json=False)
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