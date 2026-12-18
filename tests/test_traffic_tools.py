#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_traffic_tools.py — 第 14 轮 流量分析方向 4 个脚本的行为测试（pcap_summary / http_extract / dns_extract / pcap_split）。"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-traffic-")


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def eth_ip_pkt(proto, src, dst, payload=b"", sport=0, dport=0):
    eth = b"\x00" * 12 + b"\x08\x00"
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + (20 if proto == 6 else 8) + len(payload), 0, 0, 64, proto, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    if proto == 6:
        l4 = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 1024, 0, 0)
    else:
        l4 = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0)
    return eth + ip + l4 + payload


def write_pcap(path, pkts, lt=1):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, lt))
        for i, pkt in enumerate(pkts):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(pkt), len(pkt)))
            f.write(pkt)
    return path


def dns_name(n):
    return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\x00"


def dns_query(qname, qtype=1):
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + dns_name(qname) + struct.pack(">HH", qtype, 1)


def dns_answer(qname, ip="1.2.3.4", txt=None):
    body = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + dns_name(qname) + struct.pack(">HH", 16 if txt else 1, 1)
    if txt is not None:
        raw = txt.encode()
        body += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(raw) + 1) + bytes([len(raw)]) + raw
    else:
        body += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return body


def test_pcap_summary():
    p = write_pcap(os.path.join(TMP, "mix.pcap"), [
        eth_ip_pkt(6, "10.0.0.1", "10.0.0.2", b"GET / HTTP/1.1\r\n\r\n", 12345, 80),
        eth_ip_pkt(17, "10.0.0.1", "8.8.8.8", dns_query("example.com"), 55555, 53),
        b"\xff" * 6 + b"\x00" * 6 + b"\x08\x06" + b"\x00" * 28,
    ])
    j = run_json("traffic/pcap_summary.py", "--file", p)
    assert j["ok"] and j["packets"] == 3 and j["protocols"] == {"TCP": 1, "UDP": 1, "ARP": 1}, j
    assert {x["port"] for x in j["top_ports"]} == {80, 53}, j["top_ports"]
    assert any(x["ip"] == "10.0.0.1" for x in j["top_talkers"]), j["top_talkers"]
    assert any("10.0.0.1" in x["flow"] and "10.0.0.2:80" in x["flow"] for x in j["top_flows"]), j["top_flows"]
    assert j["duration"] >= 0


def test_http_extract():
    req = (b"POST /login HTTP/1.1\r\nHost: ctftest.local\r\nUser-Agent: Mozilla\r\nCookie: sid=abc\r\n"
           b"Content-Length: 20\r\n\r\nusername=admin&pwd=1")
    body = b"<html>flag{http_ok}</html>"
    assert len(body) == 26
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 26\r\n\r\n" + body
    p = write_pcap(os.path.join(TMP, "http.pcap"), [
        eth_ip_pkt(6, "10.0.0.1", "10.0.0.2", req[:30], 44444, 80),
        eth_ip_pkt(6, "10.0.0.1", "10.0.0.2", req[30:], 44444, 80),
        eth_ip_pkt(6, "10.0.0.2", "10.0.0.1", resp, 80, 44444),
    ])
    j = run_json("traffic/http_extract.py", "--file", p, "--grep", "flag")
    assert j["ok"] and j["request_count"] == 1 and j["response_count"] == 1, j
    rq = j["requests"][0]
    assert rq["method"] == "POST" and rq["path"] == "/login" and rq["host"] == "ctftest.local" and rq["cookie"] == "sid=abc", rq
    assert "username=admin" in rq["body_preview"], rq
    rs = j["responses"][0]
    assert rs["status"] == 200 and rs["ctype"] == "text/html" and "flag{http_ok}" in rs["preview"], rs
    assert "flag{http_ok}" in j["flags"], j["flags"]
    assert j["hits"] and j["hits"][0]["count"] >= 1, j["hits"]


def test_dns_extract():
    long_name = "aGVsbG8gd29ybGQgdGhpcyBpcyBiYXNlMzI.exfil.evil.example.com"
    p = write_pcap(os.path.join(TMP, "dns.pcap"), [
        eth_ip_pkt(17, "10.0.0.5", "8.8.8.8", dns_query(long_name), 5353, 53),
        eth_ip_pkt(17, "8.8.8.8", "10.0.0.5", dns_answer("a.example.com", ip="1.2.3.4"), 53, 5353),
        eth_ip_pkt(17, "8.8.8.8", "10.0.0.5", dns_answer("txt.evil.com", txt="ZmxhZ3tkbnNfdHh0fQ==AAAAAAAAAAAAAA"), 53, 5353),
    ])
    j = run_json("traffic/dns_extract.py", "--file", p)
    assert j["ok"] and j["query_count"] == 1 and j["answer_count"] == 2, j
    assert j["queries"][0]["name"] == long_name and j["queries"][0]["type"] == "A", j["queries"]
    assert any(a["type"] == "A" and a["data"] == "1.2.3.4" for a in j["answers"]), j["answers"]
    assert any(a["type"] == "TXT" and a["data"].startswith("ZmxhZ3t") for a in j["answers"]), j["answers"]
    susp = {s["name"]: s["reasons"] for s in j["suspicious"]}
    assert long_name in susp and any("超长标签" in r for r in susp[long_name]), susp
    assert any("TXT" in k for k in susp), susp


def test_pcap_split():
    p = write_pcap(os.path.join(TMP, "split.pcap"), [
        eth_ip_pkt(6, "10.0.0.1", "10.0.0.2", b"secret flag{xx}", 1111, 80),
        eth_ip_pkt(17, "10.0.0.1", "8.8.8.8", dns_query("example.com"), 55555, 53),
        eth_ip_pkt(6, "10.0.0.9", "10.0.0.2", b"nothing here", 2222, 443),
    ])
    out1 = os.path.join(TMP, "dns_only.pcap")
    j = run_json("traffic/pcap_split.py", "--file", p, "--proto", "udp", "--port", "53", "--out", out1)
    assert j["ok"] and j["total"] == 3 and j["matched"] == 1 and os.path.getsize(out1) > 24, j
    s = run_json("traffic/pcap_summary.py", "--file", out1)
    assert s["packets"] == 1 and s["protocols"] == {"UDP": 1}, s
    out2 = os.path.join(TMP, "hit.pcap")
    j2 = run_json("traffic/pcap_split.py", "--file", p, "--contains", "FLAG", "--out", out2)
    assert j2["matched"] == 1, j2
    out3 = os.path.join(TMP, "host.pcap")
    assert run_json("traffic/pcap_split.py", "--file", p, "--host", "8.8.8.8", "--out", out3)["matched"] == 1


def test_traffic_errors_and_help():
    assert run("traffic/pcap_summary.py", "--file", os.path.join(TMP, "nope.pcap"))[0] == 2
    bad = os.path.join(TMP, "bad.bin")
    open(bad, "wb").write(b"NOTPCAP" * 10)
    code, out, _ = run("traffic/pcap_summary.py", "--file", bad)
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("traffic/pcap_split.py", "--file", os.path.join(TMP, "nope.pcap"), "--out", os.path.join(TMP, "x.pcap"))[0] == 2
    for s in ("pcap_summary", "http_extract", "dns_extract", "pcap_split"):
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