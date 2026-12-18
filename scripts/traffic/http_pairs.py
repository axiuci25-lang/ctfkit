#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""http_pairs.py — 把 pcap 里 HTTP 请求的参数/表单/Cookie 拆成键值对（找账号密码最快）（CTFkit · 流量分析原创 · 第 15 轮）

重组 TCP 流 → 拆 HTTP 请求 → query string、application/x-www-form-urlencoded body、Cookie 都拆成 k=v；
--grep 关键字可以按「值里含这个串」过滤（如 pass、flag、admin），直接定位登录凭据或注入点。

用法示例：
    python scripts/traffic/http_pairs.py --file capture.pcap
    python scripts/traffic/http_pairs.py --file capture.pcap --grep pass --json
"""
import argparse
import json
import os
import re
import struct
import sys
import urllib.parse

REQUEST_RE = re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP/1\.[01]\r?\n")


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


def split_kv(s: str):
    out = {}
    for part in s.split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        out[urllib.parse.unquote_plus(k)] = urllib.parse.unquote_plus(v)
    return out


def main():
    ap = argparse.ArgumentParser(description="提取 pcap 里 HTTP 请求的 query/body/Cookie 键值对（可 --grep 按值过滤）",
                                 epilog="示例: http_pairs.py --file capture.pcap --grep pass --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--grep", default="", help="只保留「值的名字或值含此关键字」的参数（不区分大小写）")
    ap.add_argument("--max", type=int, default=30, help="最多列多少个请求（默认 30）")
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
    kw = a.grep.lower()
    rows, total, matched = [], 0, 0
    for k in order:
        s = bytes(streams[k])
        flow = "%s:%d -> %s:%d" % (k[0], k[2], k[1], k[3])
        for m in REQUEST_RE.finditer(s):
            total += 1
            method, target = m.group(1).decode(), m.group(2).decode("latin-1")
            hdr_end = s.find(b"\r\n\r\n", m.end())
            if hdr_end < 0:
                hdr_end = len(s)
            head = s[m.end():hdr_end].decode("latin-1", "replace")
            host, cookie, ctype = "", "", ""
            for line in head.split("\r\n"):
                if ":" not in line:
                    continue
                hk, hv = line.split(":", 1)
                hk = hk.strip().lower()
                if hk == "host":
                    host = hv.strip()
                elif hk == "cookie":
                    cookie = hv.strip()
                elif hk == "content-type":
                    ctype = hv.strip()
            nxt = REQUEST_RE.search(s, hdr_end + 4)
            end = nxt.start() if nxt else len(s)
            body = s[hdr_end + 4:end]
            parsed = urllib.parse.urlsplit(target)
            params = split_kv(parsed.query)
            if "application/x-www-form-urlencoded" in ctype.lower() or (b"=" in body[:2048] and not ctype.lower().startswith("multipart")):
                params.update(split_kv(body[:8192].decode("latin-1", "replace")))
            cookies = {}
            for c in cookie.split(";"):
                if "=" in c:
                    ck, _, cv = c.partition("=")
                    cookies[ck.strip()] = cv.strip()
            row = {"flow": flow, "method": method, "host": host, "path": parsed.path or target,
                   "params": params, "cookies": cookies, "ctype": ctype}
            if kw:
                hits = {k2: v for k2, v in params.items() if kw in k2.lower() or kw in str(v).lower()}
                chits = {k2: v for k2, v in cookies.items() if kw in k2.lower() or kw in str(v).lower()}
                if not hits and not chits:
                    continue
                row["matched_params"] = hits
                row["matched_cookies"] = chits
            matched += 1
            rows.append(row)
    log = ["[HTTP 参数] 请求 %d 个 | 列出 %d 个%s" % (total, matched, ("（grep=%s）" % a.grep) if kw else "")]
    for r in rows[:a.max]:
        kv = " ".join("%s=%s" % (k2, str(v2)[:40]) for k2, v2 in list(r["params"].items())[:6])
        ck = " ".join("%s=%s" % (k2, str(v2)[:24]) for k2, v2 in list(r["cookies"].items())[:4])
        log.append("  %s %s%s (%s)" % (r["method"], r["host"], r["path"], r["flow"]))
        if kv:
            log.append("      params : %s" % kv[:180])
        if ck:
            log.append("      cookies: %s" % ck[:140])
        if kw:
            log.append("      命中   : %s %s" % (r.get("matched_params") or {}, r.get("matched_cookies") or {}))
    if not rows:
        log.append("  （没有请求符合条件）")
    payload = {"ok": True, "request_count": total, "matched": matched, "requests": rows[:a.max], "grep": a.grep}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())