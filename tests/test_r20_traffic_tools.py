#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r20_traffic_tools.py — 第 20 轮 流量分析扩到 20（每子类 +1）：conv_stats / http_blob_list / tls_cert / secret_leak_scan 行为测试。"""
import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r20-traffic-")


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
    path = os.path.join(TMP, name)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, item in enumerate(pkts_ts):
            ts, b = item if isinstance(item, tuple) else (1700000000 + i, item)
            sec = int(ts); usec = int(round((ts - sec) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(b), len(b)))
            f.write(b)
    return path


def test_conv_stats():
    p = write_pcap("conv.pcap", [
        (100.0, pkt(6, "10.0.0.1", "10.0.0.2", b"a" * 100, 40000, 80)),
        (101.5, pkt(6, "10.0.0.2", "10.0.0.1", b"b" * 40, 80, 40000)),
        (105.0, pkt(6, "10.0.0.1", "10.0.0.2", b"c" * 10, 40000, 80)),
        (103.0, pkt(17, "10.0.0.3", "8.8.8.8", b"dns", 5353, 53)),
    ])
    j = run_json("traffic/conv_stats.py", "--file", p)
    assert j["ok"] and j["total_packets"] == 4 and j["flow_count"] == 2, j
    f0 = j["flows"][0]
    assert f0["packets"] == 3 and f0["duration"] == 5.0, f0
    # a 端是字典序小的 "10.0.0.1:40000"：a→b 两包（100+10 载荷 + 头），b→a 一包 40
    assert f0["a_to_b_bytes"] > f0["b_to_a_bytes"] and f0["bytes"] == f0["a_to_b_bytes"] + f0["b_to_a_bytes"], f0
    j2 = run_json("traffic/conv_stats.py", "--file", p, "--proto", "udp")
    assert j2["flow_count"] == 1 and "8.8.8.8:53" in j2["flows"][0]["flow"] and j2["flows"][0]["proto"] == "UDP", j2
    assert run_json("traffic/conv_stats.py", "--file", p, "--top", "1")["flows"][0]["packets"] == 3


def test_http_blob_list():
    r1 = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
          b"Content-Disposition: attachment; filename=\"evil.exe\"\r\nContent-Length: 5\r\n\r\nHELLO")
    r2 = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 3\r\n\r\nabc"
    p = write_pcap("blob.pcap", [
        pkt(6, "10.0.0.2", "10.0.0.1", r1, 80, 40000),
        pkt(6, "10.0.0.2", "10.0.0.1", r2, 80, 40000),
        pkt(6, "10.0.0.1", "10.0.0.2", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", 40000, 80),
    ])
    j = run_json("traffic/http_blob_list.py", "--file", p)
    assert j["ok"] and j["count"] == 2 and j["suspicious_count"] == 1, j
    o = j["objects"]
    assert o[0]["status"] == 200 and o[0]["filename"] == "evil.exe" and o[0]["length"] == 5 and o[0]["suspicious"], o[0]
    assert o[1]["status"] == 404 and o[1]["ctype"] == "text/html" and o[1]["length"] == 3 and not o[1]["suspicious"], o[1]
    # 截断对象（声明的 Content-Length 大于实际）要标 truncated
    p2 = write_pcap("blob2.pcap", [pkt(6, "10.0.0.2", "10.0.0.1", b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nshort", 80, 40000)])
    j2 = run_json("traffic/http_blob_list.py", "--file", p2)
    assert j2["count"] == 1 and j2["objects"][0]["truncated"] is True and j2["objects"][0]["length"] == 999, j2


def _tlv(tag, val):
    n = len(val)
    if n < 128:
        lb = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        lb = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + lb + val


def _seq(*items):
    return _tlv(0x30, b"".join(items))


def make_cert(subject_cn, issuer_cn, san_dns=None):
    oid_cn = _tlv(0x06, b"\x55\x04\x03")

    def name(cn):
        return _seq(_tlv(0x31, _seq(oid_cn, _tlv(0x0c, cn.encode()))))

    exts = b""
    if san_dns:
        gn = _seq(*[_tlv(0x82, d.encode()) for d in san_dns])
        exts = _tlv(0xa3, _seq(_seq(_tlv(0x06, b"\x55\x1d\x11"), _tlv(0x04, gn))))
    tbs = _seq(_tlv(0xa0, _tlv(0x02, b"\x02")), _tlv(0x02, b"\x01"), _seq(), name(issuer_cn),
               _seq(_tlv(0x17, b"260101000000Z"), _tlv(0x17, b"270101000000Z")), name(subject_cn), _seq(), exts)
    return _seq(tbs, _seq(), _tlv(0x03, b"\x00\x01"))


def tls_cert_record(ders):
    body = b"".join(len(d).to_bytes(3, "big") + d for d in ders)
    body = len(body).to_bytes(3, "big") + body
    msg = b"\x0b" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(msg)) + msg


def test_tls_cert():
    der = make_cert("flag.example.com", "issuer.test", ["flag.san.example", "other.example"])
    rec = tls_cert_record([der])
    p = write_pcap("cert.pcap", [pkt(6, "10.0.0.2", "10.0.0.1", rec, 443, 55555)])
    j = run_json("traffic/tls_cert.py", "--file", p)
    assert j["ok"] and j["count"] == 1 and j["parse_errors"] == 0, j
    c = j["certs"][0]
    assert c["subject_cn"] == "flag.example.com" and c["issuer_cn"] == "issuer.test", c
    assert c["not_before"] == "260101000000Z" and c["not_after"] == "270101000000Z", c
    assert c["san"] == ["flag.san.example", "other.example"], c["san"]
    assert c["self_signed"] is False and c["sha256"] == hashlib.sha256(der).hexdigest(), c
    assert "flag.example.com" in j["hints"] and "flag.san.example" in j["hints"], j["hints"]
    # 自签证书
    der2 = make_cert("self.local", "self.local")
    j2 = run_json("traffic/tls_cert.py", "--file", write_pcap("cert2.pcap", [pkt(6, "10.0.0.2", "10.0.0.1", tls_cert_record([der2]), 443, 55555)]))
    assert j2["count"] == 1 and j2["certs"][0]["self_signed"] is True and j2["certs"][0]["san"] == [], j2["certs"]
    # 非 TLS
    j3 = run_json("traffic/tls_cert.py", "--file", write_pcap("cert3.pcap", [pkt(6, "10.0.0.2", "10.0.0.1", b"HTTP/1.1 200 OK\r\n\r\n", 80, 40000)]))
    assert j3["ok"] and j3["count"] == 0, j3


def test_secret_leak_scan():
    auth = base64.b64encode(b"admin:pass123").decode()
    req = ("POST /login HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic %s\r\n\r\nuser=admin&password=hunter2" % auth).encode()
    ftp = b"USER bob\r\nPASS s3cret\r\n"
    flagpkt = b"GET /?q=flag%7Burl_encoded_flag%7D HTTP/1.1\r\n\r\n"
    p = write_pcap("secrets.pcap", [
        pkt(6, "10.0.0.1", "10.0.0.2", req, 40000, 80),
        pkt(6, "10.0.0.1", "10.0.0.2", ftp, 40001, 21),
        pkt(6, "10.0.0.1", "10.0.0.2", flagpkt, 40002, 80),
        pkt(6, "10.0.0.1", "10.0.0.2", b"ping KEY_ABC12345 end", 40003, 80),
    ])
    j = run_json("traffic/secret_leak_scan.py", "--file", p)
    assert j["ok"], j
    kinds = {h["kind"] for h in j["hits"]}
    assert {"basic", "password", "ftp_pass", "flag"} <= kinds, kinds
    vals = {(h["kind"], h["value"]) for h in j["hits"]}
    assert ("basic", "admin:pass123") in vals, vals
    assert ("password", "hunter2") in vals, vals
    assert ("ftp_pass", "s3cret") in vals, vals
    assert ("flag", "flag{url_encoded_flag}") in vals, vals
    assert j["flag_count"] == 1 and j["flags"] == ["flag{url_encoded_flag}"], j["flags"]
    # 自定义正则只加 extra 命中
    j2 = run_json("traffic/secret_leak_scan.py", "--file", p, "--extra-pattern", "KEY_[A-Z0-9]{8}")
    assert any(h["kind"] == "extra" and h["value"] == "KEY_ABC12345" for h in j2["hits"]), j2["hits"]


def test_r20_traffic_help():
    for s in ("conv_stats", "http_blob_list", "tls_cert", "secret_leak_scan"):
        code, out, err = run("traffic/%s.py" % s, "--help", with_json=False)
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, err[:200])
    assert run("traffic/conv_stats.py", "--file", os.path.join(TMP, "nope.pcap"))[0] == 2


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