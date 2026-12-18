#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r16_traffic_tools.py — 第 16 轮 流量分析加深 4 个脚本的行为测试（ftp_extract / tcp_streams / arp_scan / scan_detect）。"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r16-traffic-")


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def tcp_pkt(src, dst, sport, dport, payload=b"", flags=0x18):
    eth = b"\x00" * 12 + b"\x08\x00"
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + 20 + len(payload), 0, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 1024, 0, 0)
    return eth + ip + tcp + payload


def arp_pkt(op, sha, spa, tha, tpa):
    eth = tha_bytes = bytes.fromhex(tha.replace(":", ""))
    eth = tha_bytes + bytes.fromhex(sha.replace(":", "")) + b"\x08\x06"
    arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, op) + bytes.fromhex(sha.replace(":", "")) + socket.inet_aton(spa) \
        + bytes.fromhex(tha.replace(":", "")) + socket.inet_aton(tpa)
    return eth + arp


def write_pcap(name, pkts):
    path = os.path.join(TMP, name)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, b in enumerate(pkts):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(b), len(b)))
            f.write(b)
    return path


def test_ftp_extract():
    cmds = b"USER anonymous\r\nPASS guest@example.com\r\nRETR flag.zip\r\nQUIT\r\n"
    resp = b"220 welcome\r\n331 need pass\r\n230 logged in\r\n150 opening data\r\n"
    p = write_pcap("ftp.pcap", [
        tcp_pkt("10.0.0.1", "10.0.0.2", 40000, 21, cmds),
        tcp_pkt("10.0.0.2", "10.0.0.1", 21, 40000, resp),
    ])
    j = run_json("traffic/ftp_extract.py", "--file", p)
    assert j["ok"] and j["credentials"] == [{"user": "anonymous", "pass": "guest@example.com"}], j["credentials"]
    assert j["files"] == [{"op": "RETR", "name": "flag.zip"}], j["files"]
    names = [c["cmd"] for c in j["commands"]]
    assert names == ["USER", "PASS", "RETR", "QUIT"], names
    assert any(r.startswith("220") for r in j["responses"]), j["responses"]
    assert run("traffic/ftp_extract.py", "--file", os.path.join(TMP, "nope.pcap"))[0] == 2


def test_tcp_streams():
    p = write_pcap("streams.pcap", [
        tcp_pkt("10.0.0.1", "10.0.0.2", 1111, 2222, b"hello stream one"),
        tcp_pkt("10.0.0.1", "10.0.0.2", 1111, 2222, b" more"),
        tcp_pkt("10.0.0.3", "10.0.0.4", 3333, 80, b"GET /x HTTP/1.1\r\n\r\n"),
    ])
    j = run_json("traffic/tcp_streams.py", "--file", p)
    assert j["ok"] and j["stream_count"] == 2, j
    r0 = j["streams"][0]
    assert r0["flow"] == "10.0.0.1:1111 -> 10.0.0.2:2222" and r0["packets"] == 2 and r0["bytes"] == 21, r0
    assert "hello stream one" in r0["preview"], r0
    j1 = run_json("traffic/tcp_streams.py", "--file", p, "--index", "0", "--out", os.path.join(TMP, "s0.bin"))
    assert j1["dumped"] and "hello stream one more" in j1["dumped"]["view"], j1["dumped"]
    assert open(os.path.join(TMP, "s0.bin"), "rb").read() == b"hello stream one more"
    j9 = run_json("traffic/tcp_streams.py", "--file", p, "--index", "9")
    assert j9["dumped"] is None and j9["ok"] is True, j9
    assert run("traffic/tcp_streams.py", "--file", os.path.join(TMP, "nope.pcap"))[0] == 2


def test_arp_scan():
    gw_ok, gw_fake = "11:22:33:44:55:66", "de:ad:be:ef:00:01"
    host = "aa:bb:cc:dd:ee:ff"
    p = write_pcap("arp.pcap", [
        arp_pkt(1, host, "192.168.1.10", "00:00:00:00:00:00", "192.168.1.1"),
        arp_pkt(2, gw_ok, "192.168.1.1", host, "192.168.1.10"),
        arp_pkt(2, gw_fake, "192.168.1.1", host, "192.168.1.10"),
        arp_pkt(2, gw_fake, "192.168.1.1", host, "192.168.1.10"),
    ])
    j = run_json("traffic/arp_scan.py", "--file", p)
    assert j["ok"] and j["arp_packets"] == 4 and j["counts"]["request"] == 1 and j["counts"]["reply"] == 3, j["counts"]
    assert j["mappings"]["192.168.1.10"] == [host] and len(j["mappings"]["192.168.1.1"]) == 2, j["mappings"]
    sus = {s["ip"]: s["macs"] for s in j["suspicious"]}
    assert "192.168.1.1" in sus and set(sus["192.168.1.1"]) == {gw_ok, gw_fake}, sus
    j2 = run_json("traffic/arp_scan.py", "--file", p, "--host", "192.168.1.10")
    assert j2["arp_packets"] == 4, j2["arp_packets"]
    assert run("traffic/arp_scan.py", "--file", os.path.join(TMP, "nope.pcap"))[0] == 2


def test_scan_detect():
    pkts = [tcp_pkt("10.0.0.66", "10.0.0.1", 50000 + i, 20 + i, b"", flags=0x02) for i in range(13)]
    pkts += [
        tcp_pkt("10.0.0.5", "10.0.0.2", 4444, 80, b"", flags=0x02),
        tcp_pkt("10.0.0.5", "10.0.0.2", 4444, 80, b"GET / HTTP/1.1\r\n\r\n", flags=0x18),
        tcp_pkt("10.0.0.2", "10.0.0.5", 80, 4444, b"", flags=0x10),
    ]
    p = write_pcap("scan.pcap", pkts)
    j = run_json("traffic/scan_detect.py", "--file", p, "--threshold", "10")
    assert j["ok"] and j["tcp_packets"] == 16 and j["pairs"] == 3, j  # 含 10.0.0.2→10.0.0.5 的反向单包
    sc = j["scanners"]
    assert len(sc) == 1 and sc[0]["src"] == "10.0.0.66" and sc[0]["ports_count"] == 13, sc
    assert sc[0]["syn_only"] == 13 and sc[0]["syn_ratio"] == 1.0 and sc[0]["ports"] == list(range(20, 33)), sc[0]
    assert any("不同端口" in r for r in sc[0]["reasons"]), sc[0]["reasons"]
    j2 = run_json("traffic/scan_detect.py", "--file", p, "--threshold", "20")
    # 66 的 13 个端口不够 20，但纯 SYN 比例 100% 且包数 13 ≥ 10 → 仍按 SYN 比例命中
    assert len(j2["scanners"]) == 1 and any("SYN" in r for r in j2["scanners"][0]["reasons"]), j2["scanners"]
    pairs = {(x["src"], x["dst"]): x for x in j2["all_pairs"]}
    assert pairs[("10.0.0.5", "10.0.0.2")]["suspicious"] is False, pairs


def test_r16_traffic_help():
    for s in ("ftp_extract", "tcp_streams", "arp_scan", "scan_detect"):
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