#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""http_extract.py — 从 pcap/pcapng 里重组 TCP 流并提取 HTTP 请求/响应/关键字/flag（CTFkit · 流量分析原创 · 第 14 轮）

做法：按 (src,dst,sport,dport) 五元组把 TCP 载荷顺序拼成流 → 用正则拆 HTTP 请求行与响应状态行 → 解析头；
不用 scapy，纯标准库；支持经典 pcap 与 pcapng(EPB)。

用法示例：
    python scripts/traffic/http_extract.py --file capture.pcap
    python scripts/traffic/http_extract.py --file capture.pcap --grep password --json
"""
import argparse
import json
import os
import re
import socket
import struct
import sys

REQUEST_RE = re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE) (\S+) HTTP/1\.[01]\r?\n")
RESPONSE_RE = re.compile(rb"HTTP/1\.[01] (\d{3}) ([^\r\n]*)\r?\n")
FLAG_RE = re.compile(rb"(?:flag|ctf|nctf|nssctf|iscc|hgame|dasctf)\{[^}\r\n]{1,200}\}", re.I)


def iter_packets(data: bytes):
    if len(data) < 4:
        raise ValueError("文件太短")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        def gen_ng():
            off, lt = 0, 1
            while off + 12 <= len(data):
                btype, blen = struct.unpack("<II", data[off:off + 8])
                if blen < 12 or off + blen > len(data):
                    break
                body = data[off + 8:off + blen - 4]
                if btype == 1 and len(body) >= 8:
                    lt = struct.unpack("<H", body[:2])[0]
                elif btype == 6 and len(body) >= 20:
                    _i, hi, lo, cap, _o = struct.unpack("<IIIII", body[:20])
                    yield body[20:20 + cap], lt
                off += blen
        return gen_ng()
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError("不是 pcap/pcapng")
    lt = struct.unpack(endian + "I", data[20:24])[0]

    def gen():
        off = 24
        while off + 16 <= len(data):
            _s, _u, cap, _o = struct.unpack(endian + "IIII", data[off:off + 16])
            pkt = data[off + 16:off + 16 + cap]
            if len(pkt) < cap:
                break
            yield pkt, lt
            off += 16 + cap
    return gen()


def tcp_payload(pkt: bytes, lt: int):
    """返回 (src,dst,sport,dport,payload) 或 None。"""
    if lt in (101, 12, 228):
        ip = pkt
    elif len(pkt) >= 14:
        et = struct.unpack(">H", pkt[12:14])[0]
        off = 14
        while et in (0x8100, 0x88A8) and len(pkt) >= off + 4:
            et = struct.unpack(">H", pkt[off + 2:off + 4])[0]
            off += 4
        if et != 0x0800:
            return None
        ip = pkt[off:]
    else:
        return None
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    if ip[9] != 6 or len(ip) < ihl + 20:
        return None
    total = struct.unpack(">H", ip[2:4])[0]
    ip = ip[:total] if 20 <= total <= len(ip) else ip
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    sport, dport = struct.unpack(">HH", ip[ihl:ihl + 4])
    thl = (ip[ihl + 12] >> 4) * 4
    if thl < 20 or len(ip) < ihl + thl:
        return None
    return src, dst, sport, dport, ip[ihl + thl:]


def parse_headers(raw: bytes):
    txt = raw.decode("latin-1", "replace")
    out = {}
    for line in txt.split("\r\n")[1:]:
        if not line.strip():
            break
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


def body_slice(stream: bytes, hdr_end: int, headers: dict, end: int) -> bytes:
    if "content-length" in headers:
        try:
            n = int(headers["content-length"])
            return stream[hdr_end:hdr_end + max(0, n)]
        except ValueError:
            pass
    return stream[hdr_end:end]


def extract(stream: bytes):
    reqs, resps = [], []
    for m in REQUEST_RE.finditer(stream):
        hdr_end = stream.find(b"\r\n\r\n", m.end())
        if hdr_end < 0:
            hdr_end = len(stream)
        hdrs = parse_headers(stream[m.start():hdr_end + 4])
        nxt = REQUEST_RE.search(stream, hdr_end + 4)
        end = nxt.start() if nxt else len(stream)
        body = body_slice(stream, hdr_end + 4, hdrs, end)
        reqs.append({"method": m.group(1).decode(), "path": m.group(2).decode("latin-1"), "host": hdrs.get("host", ""),
                     "ua": hdrs.get("user-agent", ""), "cookie": hdrs.get("cookie", ""),
                     "body_len": len(body), "body_preview": body[:200].decode("utf-8", "replace")})
    for m in RESPONSE_RE.finditer(stream):
        hdr_end = stream.find(b"\r\n\r\n", m.end())
        if hdr_end < 0:
            hdr_end = len(stream)
        hdrs = parse_headers(stream[m.start():hdr_end + 4])
        nxt = RESPONSE_RE.search(stream, hdr_end + 4)
        end = nxt.start() if nxt else len(stream)
        body = body_slice(stream, hdr_end + 4, hdrs, end)
        resps.append({"status": int(m.group(1)), "reason": m.group(2).decode("latin-1"),
                      "ctype": hdrs.get("content-type", ""), "length": len(body),
                      "preview": body[:160].decode("utf-8", "replace")})
    return reqs, resps


def main():
    ap = argparse.ArgumentParser(description="pcap 里重组 TCP 流并提取 HTTP 请求/响应/关键字/flag",
                                 epilog="示例: http_extract.py --file capture.pcap --grep pass --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--grep", default="", help="要搜的关键字（不区分大小写，命中处给出所在流）")
    ap.add_argument("--max", type=int, default=20, help="每类最多列出条数（默认 20）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
        streams, order = {}, []
        for pkt, lt in iter_packets(data):
            r = tcp_payload(pkt, lt)
            if not r or not r[4]:
                continue
            k = (r[0], r[1], r[2], r[3])
            if k not in streams:
                streams[k] = bytearray()
                order.append(k)
            streams[k] += r[4]
    except Exception as e:
        return fail("解析失败: %s" % e)
    reqs, resps, flags, hits = [], [], [], []
    kw = a.grep.encode("utf-8", "ignore").lower() if a.grep else b""
    for k in order:
        s = bytes(streams[k])
        flow_name = "%s:%d -> %s:%d" % (k[0], k[2], k[1], k[3])
        rq, rs = extract(s)
        for x in rq:
            x["flow"] = flow_name
        for x in rs:
            x["flow"] = flow_name
        reqs += rq
        resps += rs
        for fm in FLAG_RE.finditer(s):
            flags.append(fm.group(0).decode("utf-8", "replace"))
        if kw:
            cnt = s.lower().count(kw)
            if cnt:
                idx = s.lower().find(kw)
                ctx = s[max(0, idx - 30):idx + len(kw) + 50].decode("utf-8", "replace").replace("\r", " ").replace("\n", " ")
                hits.append({"flow": flow_name, "count": cnt, "context": ctx})
    log = ["[HTTP 提取] %d 条 TCP 流 | 请求 %d | 响应 %d | flag 命中 %d" % (len(order), len(reqs), len(resps), len(flags))]
    for x in reqs[:a.max]:
        log.append("  >> %s %s%s (Host=%s) body=%dB" % (x["method"], x["host"], x["path"], x["host"], x["body_len"]))
        if x["body_preview"]:
            log.append("     body: %s" % x["body_preview"].replace("\n", " ")[:120])
    for x in resps[:a.max]:
        log.append("  << %d %s (%s %dB) %s" % (x["status"], x["reason"], x["ctype"] or "-", x["length"], x["preview"].replace("\n", " ")[:80]))
    for fl in flags[:a.max]:
        log.append("  [flag] %s" % fl)
    for h in hits[:a.max]:
        log.append("  [grep:%s x%d] %s | %s" % (a.grep, h["count"], h["flow"], h["context"][:100]))
    payload = {"ok": True, "streams": len(order), "requests": reqs[:a.max], "responses": resps[:a.max],
               "request_count": len(reqs), "response_count": len(resps), "flags": flags[:a.max], "hits": hits[:a.max]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())