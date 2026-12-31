#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""secret_leak_scan.py — 扫描 pcap 明文载荷里的敏感信息（flag / Basic 认证 / Bearer / 表单密码 / FTP PASS）（CTFkit · 流量分析原创 · 第 20 轮）

流量题找 flag、找「谁泄露了密码」：对每个 TCP/UDP 包的载荷扫描常见模式：
  - flag 形态：flag{...} / ctf{...} / 自定义正则（--extra-pattern）
  - HTTP 头：Authorization: Basic base64（自动解出 user:pass）、Authorization: Bearer <token>
  - 表单：password= / passwd= / pwd=
  - FTP：USER xxx / PASS xxx
结果按 (kind, value) 去重并记录来源流，泄露的明文 flag 排最前。

用法示例：
    python scripts/traffic/secret_leak_scan.py --file capture.pcap
    python scripts/traffic/secret_leak_scan.py --file capture.pcap --extra-pattern "KEY_[A-Za-z0-9]{8,}" --json
"""
import argparse
import base64
import json
import os
import re
import socket
import struct
import sys
import urllib.parse

PATTERNS = [
    ("flag", re.compile(rb"(?i)(?:picoctf|sun|flag|ctf)[A-Za-z0-9_]*\{[^{}\r\n]{1,120}\}")),
    ("basic", re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]{4,})", re.I)),
    ("bearer", re.compile(rb"Authorization:\s*Bearer\s+([A-Za-z0-9._\-+/=]{6,})", re.I)),
    ("password", re.compile(rb"(?:password|passwd|pwd)=([^&\s\r\n]{1,80})", re.I)),
    ("ftp_pass", re.compile(rb"(?:^|\r\n)PASS\s+([^\r\n]{1,80})")),
]


def iter_payloads(data: bytes):
    """yield (src, dst, sport, dport, payload) for TCP/UDP IPv4"""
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
                pkts.append((lt, body[20:20 + struct.unpack("<I", body[12:16])[0]]))
            off += bl
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        en = "<" if magic[0] in (0xd4, 0x4d) else ">"
        lt = struct.unpack(en + "I", data[20:24])[0]
        off = 24
        while off + 16 <= len(data):
            _s, _u, cap, _o = struct.unpack(en + "IIII", data[off:off + 16])
            pkts.append((lt, data[off + 16:off + 16 + cap]))
            off += 16 + cap
    else:
        raise ValueError("不是 pcap/pcapng")
    for lt, pkt in pkts:
        if lt in (101, 12, 228):
            ip = pkt
        elif len(pkt) >= 14:
            et = struct.unpack(">H", pkt[12:14])[0]; o = 14
            while et in (0x8100, 0x88A8) and len(pkt) >= o + 4:
                et = struct.unpack(">H", pkt[o + 2:o + 4])[0]; o += 4
            if et != 0x0800:
                continue
            ip = pkt[o:]
        else:
            continue
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        ip = ip[:total] if 20 <= total <= len(ip) else ip
        proto = ip[9]
        if proto not in (6, 17) or len(ip) < ihl + 8:
            continue
        hdr = 20 if proto == 6 else 8
        if proto == 6 and len(ip) < ihl + 20:
            continue
        if proto == 6:
            hdr = (ip[ihl + 12] >> 4) * 4
            if hdr < 20:
                continue
        payload = ip[ihl + hdr:]
        if payload:
            sport, dport = struct.unpack(">HH", ip[ihl:ihl + 4])
            yield socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), sport, dport, payload


def main():
    ap = argparse.ArgumentParser(description="扫描 pcap 明文载荷里的敏感信息：flag / Basic 认证 / Bearer / 表单密码 / FTP PASS",
                                 epilog="示例: secret_leak_scan.py --file capture.pcap --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--extra-pattern", default="", help="额外正则（在 URL 解码后的文本上匹配）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    extra_re = None
    if a.extra_pattern.strip():
        try:
            extra_re = re.compile(a.extra_pattern.encode())
        except re.error as e:
            return fail("--extra-pattern 正则非法: %s" % e, 2)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
        rows = list(iter_payloads(data))
    except Exception as e:
        return fail("解析失败: %s" % e)

    hits, seen = [], set()

    def add(kind, value, flow, ctx):
        key = (kind, value)
        if key in seen:
            return
        seen.add(key)
        hits.append({"kind": kind, "value": value, "flow": flow, "context": ctx[:80]})

    for src, dst, sport, dport, payload in rows:
        flow = "%s:%d -> %s:%d" % (src, sport, dst, dport)
        decoded = urllib.parse.unquote_plus(payload.decode("latin-1", "replace")).encode("latin-1", "replace")
        for kind, rx in PATTERNS:
            for m in rx.finditer(payload):
                val = m.group(1) if m.groups() else m.group(0)
                if kind == "basic":
                    try:
                        val = base64.b64decode(val).decode("utf-8", "replace")
                    except Exception:
                        pass
                vs = val if isinstance(val, str) else val.decode("latin-1", "replace")
                add(kind, vs, flow, payload[max(0, m.start() - 10):m.end() + 10].decode("latin-1", "replace"))
        if decoded != payload:
            for kind, rx in PATTERNS[:1] + PATTERNS[3:4]:
                for m in rx.finditer(decoded):
                    val = m.group(1) if m.groups() else m.group(0)
                    add(kind, val.decode("latin-1", "replace"), flow, "(url-decoded) " + decoded[max(0, m.start() - 10):m.end() + 10].decode("latin-1", "replace"))
        if extra_re is not None:
            for m in extra_re.finditer(decoded):
                add("extra", m.group(0).decode("latin-1", "replace"), flow, "(extra) " + m.group(0).decode("latin-1", "replace"))

    flags = [h for h in hits if h["kind"] == "flag"]
    log = ["[明文敏感信息扫描] 命中 %d 条（flag 形态 %d 条）" % (len(hits), len(flags))]
    for h in flags + [h for h in hits if h["kind"] != "flag"]:
        log.append("  [%-8s] %-48s  ← %s" % (h["kind"], h["value"][:48], h["flow"]))
    if not hits:
        log.append("  （没扫到；HTTPS 密文扫不到，试试 tls_cert / http_extract）")
    payload = {"ok": True, "count": len(hits), "flag_count": len(flags), "hits": hits, "flags": [h["value"] for h in flags]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())