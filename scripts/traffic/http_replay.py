#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""http_replay.py — 把 pcap 里的 HTTP 请求翻译成 curl 命令与 Python requests 片段（CTFkit · 流量分析原创 · 第 17 轮）

流量题看完请求想复现（重放/改包）：本工具重组 TCP 流、拆出 HTTP 请求（方法/Host/路径/头/body），
为每个请求生成等价 curl 与 python requests 代码（只生成文本，不联网、不发请求）。

用法示例：
    python scripts/traffic/http_replay.py --file capture.pcap
    python scripts/traffic/http_replay.py --file capture.pcap --max 5 --json
"""
import argparse
import json
import os
import re
import struct
import sys

REQUEST_RE = re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP/1\.[01]\r?\n")
KEEP_HDR = ("host", "cookie", "content-type", "user-agent", "authorization", "referer", "x-forwarded-for")


def iter_tcp(data: bytes):
    if len(data) < 4:
        raise ValueError("文件太短")
    magic = data[:4]
    pkts = []
    if magic == b"\x0a\x0d\x0d\x0a":
        off, lt = 0, 1
        while off + 12 <= len(data):
            bt, bl = struct.unpack("<II", data[off:off + 8])
            if bl < 12 or off + bl > len(data):
                break
            body = data[off + 8:off + bl - 4]
            if bt == 1 and len(body) >= 8:
                lt = struct.unpack("<H", body[:2])[0]
            elif bt == 6 and len(body) >= 20:
                pkts.append((body[20:20 + struct.unpack("<I", body[12:16])[0]], lt))
            off += bl
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        en = "<" if magic[0] in (0xd4, 0x4d) else ">"
        lt = struct.unpack(en + "I", data[20:24])[0]
        off = 24
        while off + 16 <= len(data):
            _s, _u, cap, _o = struct.unpack(en + "IIII", data[off:off + 16])
            pkts.append((data[off + 16:off + 16 + cap], lt))
            off += 16 + cap
    else:
        raise ValueError("不是 pcap/pcapng")
    import socket
    streams, order = {}, []
    for pkt, lt in pkts:
        if lt in (101, 12, 228):
            ip = pkt
        elif len(pkt) >= 14:
            et = struct.unpack(">H", pkt[12:14])[0]
            o = 14
            while et in (0x8100, 0x88A8) and len(pkt) >= o + 4:
                et = struct.unpack(">H", pkt[o + 2:o + 4])[0]; o += 4
            if et != 0x0800:
                continue
            ip = pkt[o:]
        else:
            continue
        if len(ip) < 40 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        ip = ip[:total] if 20 <= total <= len(ip) else ip
        if len(ip) < ihl + 20:
            continue
        src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
        thl = (ip[ihl + 12] >> 4) * 4
        if thl < 20 or len(ip) < ihl + thl:
            continue
        payload = ip[ihl + thl:]
        if not payload:
            continue
        k = (src, dst, sp, dp)
        if k not in streams:
            streams[k] = bytearray(); order.append(k)
        streams[k] += payload
    return order, streams


def sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def main():
    ap = argparse.ArgumentParser(description="pcap 里的 HTTP 请求 → 等价 curl 命令 / Python requests 代码（只生成文本，不联网）",
                                 epilog="示例: http_replay.py --file capture.pcap --max 5 --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--max", type=int, default=10, help="最多生成几个请求（默认 10）")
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
        order, streams = iter_tcp(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    out = []
    for k in order:
        s = bytes(streams[k])
        for m in REQUEST_RE.finditer(s):
            method, target = m.group(1).decode(), m.group(2).decode("latin-1")
            hdr_end = s.find(b"\r\n\r\n", m.end())
            if hdr_end < 0:
                hdr_end = len(s)
            head = s[m.end():hdr_end].decode("latin-1", "replace")
            hdrs = {}
            for line in head.split("\r\n"):
                if ":" in line:
                    hk, hv = line.split(":", 1)
                    hdrs[hk.strip().lower()] = hv.strip()
            nxt = REQUEST_RE.search(s, hdr_end + 4)
            end = nxt.start() if nxt else len(s)
            body = s[hdr_end + 4:end].decode("latin-1", "replace")
            host = hdrs.get("host", k[1])
            url = "http://%s%s" % (host, target if target.startswith("/") else "/" + target)
            keep = {hk: hdrs[hk] for hk in KEEP_HDR if hk in hdrs and hk != "host"}
            parts = ["curl -X %s %s" % (method, sh_quote(url))]
            for hk, hv in keep.items():
                parts.append("-H %s" % sh_quote("%s: %s" % (hk, hv)))
            if body:
                parts.append("--data-raw %s" % sh_quote(body[:2000]))
            curl = " \\\n  ".join(parts)
            py_call = "requests.%s(%r" % (method.lower() if method in ("GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS") else "request", url)
            if method not in ("GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS"):
                py_call = "requests.request(%r, %r" % (method, url)
            if keep:
                py_call += ", headers=%r" % keep
            if body:
                py_call += ", data=%r" % body[:2000]
            py = py_call + ")"
            out.append({"flow": "%s:%d -> %s:%d" % (k[0], k[2], k[1], k[3]), "method": method, "url": url,
                        "headers": keep, "body_len": len(body), "curl": curl, "python": py})
            if len(out) >= a.max:
                break
        if len(out) >= a.max:
            break
    log = ["[HTTP 重放素材] 生成 %d 个请求的 curl / python 片段（仅文本，未联网）" % len(out)]
    for i, r in enumerate(out):
        log.append("--- #%d %s %s (%s) ---" % (i, r["method"], r["url"], r["flow"]))
        log.append(r["curl"])
        log.append("  # python: " + r["python"][:300])
    if not out:
        log.append("  （没找到 HTTP 请求）")
    payload = {"ok": True, "count": len(out), "requests": out}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())