#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r17_traffic_tools.py — 第 17 轮 流量分析扩到 16：http_replay / tls_sni / beacon_detect / service_map 行为测试。"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r17-traffic-")


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def pkt(proto, src, dst, payload=b"", sport=40000, dport=80, flags=0x18):
    eth = b"\x00" * 12 + b"\x08\x00"
    if proto == 6:
        l4 = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 1024, 0, 0)
    else:
        l4 = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4) + len(payload), 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return eth + ip + l4 + payload


def write_pcap(name, pkts_ts):
    """pkts_ts: [(ts, bytes)] 或 [bytes]（默认 ts 递增）。"""
    path = os.path.join(TMP, name)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, item in enumerate(pkts_ts):
            ts, b = item if isinstance(item, tuple) else (1700000000 + i, item)
            sec = int(ts); usec = int(round((ts - sec) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(b), len(b)))
            f.write(b)
    return path


def client_hello(sni, alpn=("h2", "http/1.1")):
    sni_entry = b"\x00" + struct.pack(">H", len(sni)) + sni.encode()
    sni_data = struct.pack(">H", len(sni_entry)) + sni_entry
    exts = struct.pack(">HH", 0x0000, len(sni_data)) + sni_data
    if alpn:
        al = b"".join(bytes([len(p)]) + p.encode() for p in alpn)
        al_data = struct.pack(">H", len(al)) + al
        exts += struct.pack(">HH", 0x0010, len(al_data)) + al_data
    body = struct.pack(">H", 0x0303) + b"\x11" * 32 + b"\x00" + struct.pack(">H", 2) + b"\x13\x01" + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def test_http_replay():
    req = (b"POST /login HTTP/1.1\r\nHost: a.test\r\nCookie: sid=1\r\nUser-Agent: UA/1\r\n"
           b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nuser=a&p=1")
    p = write_pcap("replay.pcap", [pkt(6, "10.0.0.1", "10.0.0.2", req, 44444, 80)])
    j = run_json("traffic/http_replay.py", "--file", p)
    assert j["ok"] and j["count"] == 1, j
    r = j["requests"][0]
    assert r["method"] == "POST" and r["url"] == "http://a.test/login", r
    assert r["headers"].get("cookie") == "sid=1" and r["headers"].get("user-agent") == "UA/1", r["headers"]
    assert r["curl"].startswith("curl -X POST 'http://a.test/login'") and "--data-raw 'user=a&p=1'" in r["curl"], r["curl"]
    assert r["curl"].count("-H ") == 3, r["curl"]
    assert r["python"].startswith("requests.post('http://a.test/login'"), r["python"]


def test_tls_sni():
    hello = client_hello("flag.example.com")
    p = write_pcap("tls.pcap", [pkt(6, "10.0.0.1", "10.0.0.2", hello, 55555, 443)])
    j = run_json("traffic/tls_sni.py", "--file", p)
    assert j["ok"] and j["count"] == 1, j
    h = j["hellos"][0]
    assert h["sni"] == "flag.example.com" and h["version_name"] == "TLS1.2", h
    assert h["alpn"] == ["h2", "http/1.1"], h["alpn"]
    assert j["sni_list"] == ["flag.example.com"], j["sni_list"]
    p2 = write_pcap("nontls.pcap", [pkt(6, "10.0.0.1", "10.0.0.2", b"GET / HTTP/1.1\r\n\r\n")])
    j2 = run_json("traffic/tls_sni.py", "--file", p2)
    assert j2["ok"] and j2["count"] == 0, j2


def test_beacon_detect():
    # 流 A：每 ~10s 一次 → 周期；流 B：间隔乱 → 不规律
    pts = []
    for i, off in enumerate([0, 10.1, 19.9, 30.2, 40.0, 50.1]):
        pts.append((off, pkt(6, "10.0.0.9", "10.0.0.66", b"", 5555, 4444, flags=0x02)))
    for off in [0, 1, 5, 6, 20, 21]:
        pts.append((off, pkt(6, "10.0.0.1", "10.0.0.2", b"", 40000, 80, flags=0x18)))
    pts.sort(key=lambda x: x[0])
    p = write_pcap("beacon.pcap", pts)
    j = run_json("traffic/beacon_detect.py", "--file", p)
    assert j["ok"] and j["candidates"] == 2 and j["suspicious_count"] == 1, j
    s = j["suspicious"][0]
    assert "10.0.0.66:4444" in s["flow"] and s["packets"] == 6 and s["periodic"] is True, s
    assert 9.5 <= s["intervals"]["mean"] <= 10.6 and s["intervals"]["cv"] < 0.05, s["intervals"]
    other = [r for r in j["top_regular"] if "10.0.0.2:80" in r["flow"]][0]
    assert other["periodic"] is False and other["intervals"]["cv"] > 0.3, other
    j2 = run_json("traffic/beacon_detect.py", "--file", p, "--min-count", "7")
    assert j2["candidates"] == 0 and j2["suspicious_count"] == 0, j2


def test_service_map():
    p = write_pcap("svc.pcap", [
        pkt(6, "10.0.0.1", "10.0.0.2", b"hi", 40001, 80),
        pkt(6, "10.0.0.1", "10.0.0.2", b"", 40002, 4444),
        pkt(17, "10.0.0.1", "8.8.8.8", b"dns", 40003, 53),
        pkt(6, "10.0.0.1", "10.0.0.2", b"", 40004, 3306),
        pkt(6, "10.0.0.1", "10.0.0.2", b"x", 40005, 12345),
    ])
    j = run_json("traffic/service_map.py", "--file", p)
    assert j["ok"] and j["port_count"] >= 5, j
    svc = {(s["proto"], s["port"]): s for s in j["services"]}
    assert svc[("TCP", 80)]["name"] == "http" and svc[("UDP", 53)]["name"] == "dns" and svc[("TCP", 3306)]["name"] == "mysql", svc
    assert svc[("TCP", 4444)]["suspicious"] and "反弹" in svc[("TCP", 4444)]["suspicious"], svc[("TCP", 4444)]
    assert 12345 in j["unknown_ports"] and any(s["port"] == 4444 for s in j["suspicious"]), j["suspicious"]
    assert svc[("TCP", 4444)]["packets"] == 1 and svc[("TCP", 4444)]["bytes"] > 0, svc[("TCP", 4444)]


def test_r17_traffic_help():
    for s in ("http_replay", "tls_sni", "beacon_detect", "service_map"):
        code, out, err = run("traffic/%s.py" % s, "--help", with_json=False)
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, err[:200])
    assert run("traffic/tls_sni.py", "--file", os.path.join(TMP, "nope.pcap"))[0] == 2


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