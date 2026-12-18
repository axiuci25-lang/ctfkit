#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r15_traffic_tools.py — 第 15 轮 流量分析加深 4 个脚本的行为测试（webshell_analyze / icmp_extract / file_restore / http_pairs）。"""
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
TMP = tempfile.mkdtemp(prefix="ctfkit-r15-traffic-")


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def pkt(proto, src, dst, payload=b"", sport=0, dport=0, icmp_type=8):
    eth = b"\x00" * 12 + b"\x08\x00"
    if proto == 1:
        l4 = struct.pack(">BBHHH", icmp_type, 0, 0, 0, 0)
    elif proto == 6:
        l4 = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 1024, 0, 0)
    else:
        l4 = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4) + len(payload), 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return eth + ip + l4 + payload


def write_pcap(name, pkts):
    path = os.path.join(TMP, name)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, b in enumerate(pkts):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(b), len(b)))
            f.write(b)
    return path


def test_webshell_analyze():
    evil = b"GET /shell.php?cmd=system('cat%20/etc/passwd')&x=1 HTTP/1.1\r\nHost: t.local\r\n\r\n"
    posts = b"POST /x.php HTTP/1.1\r\nHost: t.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 46\r\n\r\na=eval($_POST['cmd'])&b=%60whoami%60&pad=123"
    benign = b"GET /index.php?id=1&page=2 HTTP/1.1\r\nHost: t.local\r\n\r\n"
    p = write_pcap("web.pcap", [
        pkt(6, "10.0.0.1", "10.0.0.2", evil, 1111, 80),
        pkt(6, "10.0.0.1", "10.0.0.2", posts, 1112, 80),
        pkt(6, "10.0.0.1", "10.0.0.2", benign, 1113, 80),
    ])
    j = run_json("traffic/webshell_analyze.py", "--file", p)
    assert j["ok"] and j["request_count"] == 3 and j["suspicious_count"] == 2, j
    top = j["suspicious"][0]
    assert top["score"] >= 3 and {"php_eval", "php_superglobal", "backtick"} <= set(top["rules"]), top
    rules_all = {r for x in j["suspicious"] for r in x["rules"]}
    assert {"php_exec", "php_eval", "php_superglobal", "backtick", "shell_cmd"} <= rules_all, rules_all
    get_shell = [x for x in j["suspicious"] if x["path"] == "/shell.php"][0]
    assert {"php_exec", "shell_cmd"} <= set(get_shell["rules"]), get_shell
    assert all("index.php" not in x["path"] for x in j["suspicious"]), j["suspicious"]
    j2 = run_json("traffic/webshell_analyze.py", "--file", p, "--min-score", "1")
    assert j2["suspicious_count"] == 2, j2["suspicious_count"]


def test_icmp_extract():
    p = write_pcap("icmp.pcap", [
        pkt(1, "10.0.0.5", "10.0.0.9", b"flag{ping_tunnel}", icmp_type=8),
        pkt(1, "10.0.0.5", "10.0.0.9", b"part2_of_data_hidden_here", icmp_type=8),
        pkt(1, "10.0.0.9", "10.0.0.5", b"reply-ok", icmp_type=0),
        pkt(1, "10.0.0.5", "10.0.0.9", b"hi", icmp_type=8),
    ])
    j = run_json("traffic/icmp_extract.py", "--file", p, "--min-payload", "4")
    assert j["ok"] and j["icmp_packets"] == 4 and j["matched_packets"] == 3, j
    fl = {f["flow"]: f for f in j["flows"]}
    k = "10.0.0.5 -> 10.0.0.9 [echo-request]"
    assert k in fl and fl[k]["packets"] == 2 and "flag{ping_tunnel}" in fl[k]["preview"], fl
    assert "flag{ping_tunnel}" in j["flag_like"], j["flag_like"]
    j2 = run_json("traffic/icmp_extract.py", "--file", p, "--min-payload", "10")
    assert j2["matched_packets"] == 2, j2["matched_packets"]
    assert run("traffic/icmp_extract.py", "--file", os.path.join(TMP, "nope.pcap"))[0] == 2


def make_zip():
    import io
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("secret.txt", "flag{from_pcap_zip}")
    return bio.getvalue()


def test_file_restore():
    png = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"AB" * 10 + b"IEND\xaeB`\x82"
    z = make_zip()
    http = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"blob.png\"\r\n"
            b"Content-Length: 117\r\n\r\n" + png)
    ftp = b"hello" + z + b"tail"
    p = write_pcap("files.pcap", [
        pkt(6, "10.0.0.2", "10.0.0.1", http, 80, 44444),
        pkt(6, "10.0.0.3", "10.0.0.1", ftp, 20, 55555),
    ])
    j = run_json("traffic/file_restore.py", "--file", p)
    assert j["ok"] and j["streams"] == 2 and j["count"] == 2, j
    types = {f["type"] for f in j["found"]}
    assert types == {"png", "zip"}, types
    pngf = [f for f in j["found"] if f["type"] == "png"][0]
    assert pngf["size"] == len(png) and pngf["complete"] is True and "@0" in pngf["stream"] or pngf["offset"] >= 0, pngf
    assert j["http_hints"] and j["http_hints"][0]["filename"] == "blob.png", j["http_hints"]
    out = os.path.join(TMP, "restored")
    j2 = run_json("traffic/file_restore.py", "--file", p, "--out", out)
    assert j2["extracted"] == 2 and len(os.listdir(out)) == 2, j2
    saved_png = [fn for fn in os.listdir(out) if fn.endswith(".png")][0]
    assert open(os.path.join(out, saved_png), "rb").read() == png
    assert run("traffic/file_restore.py", "--file", os.path.join(TMP, "nope.pcap"))[0] == 2


def test_http_pairs():
    login = (b"POST /login HTTP/1.1\r\nHost: t.local\r\nContent-Type: application/x-www-form-urlencoded\r\n"
             b"Cookie: sid=abc; theme=dark\r\nContent-Length: 27\r\n\r\nuser=admin&pass=Sup3rS3cret!1")
    getq = b"GET /search?q=flag&page=2 HTTP/1.1\r\nHost: t.local\r\n\r\n"
    p = write_pcap("pairs.pcap", [pkt(6, "10.0.0.1", "10.0.0.2", login, 2222, 80), pkt(6, "10.0.0.1", "10.0.0.2", getq, 2223, 80)])
    j = run_json("traffic/http_pairs.py", "--file", p)
    assert j["ok"] and j["request_count"] == 2 and j["matched"] == 2, j
    login_req = [r for r in j["requests"] if r["path"] == "/login"][0]
    assert login_req["params"] == {"user": "admin", "pass": "Sup3rS3cret!1"}, login_req["params"]
    assert login_req["cookies"] == {"sid": "abc", "theme": "dark"}, login_req["cookies"]
    j2 = run_json("traffic/http_pairs.py", "--file", p, "--grep", "pass")
    assert j2["matched"] == 1 and j2["requests"][0]["matched_params"] == {"pass": "Sup3rS3cret!1"}, j2["requests"]
    j3 = run_json("traffic/http_pairs.py", "--file", p, "--grep", "flag")
    assert j3["matched"] == 1 and j3["requests"][0]["matched_params"] == {"q": "flag"}, j3["requests"]


def test_r15_traffic_help():
    for s in ("webshell_analyze", "icmp_extract", "file_restore", "http_pairs"):
        code, out, err = run("traffic/%s.py" % s, "--help", with_json=False)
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