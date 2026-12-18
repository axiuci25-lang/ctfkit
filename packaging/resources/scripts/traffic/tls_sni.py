#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tls_sni.py — 从 pcap 的 TLS ClientHello 里提取 SNI 域名 / ALPN / TLS 版本（CTFkit · 流量分析原创 · 第 17 轮）

HTTPS 流量加密看不了内容，但 ClientHello 是明文的：里面的 server_name(SNI) 直接暴露访问的域名，
ALPN 能看出 h2/http1.1，supported_versions 能看 TLS1.3。流量题「访问了哪个网站」靠它。

用法示例：
    python scripts/traffic/tls_sni.py --file capture.pcap
    python scripts/traffic/tls_sni.py --file capture.pcap --json
"""
import argparse
import json
import os
import struct
import sys

TLS_VERSIONS = {0x0300: "SSL3.0", 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}


def iter_tcp_payload(data: bytes):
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
        thl = (ip[ihl + 12] >> 4) * 4
        if thl < 20 or len(ip) < ihl + thl:
            continue
        payload = ip[ihl + thl:]
        if payload:
            yield payload


def parse_client_hello(p: bytes):
    """p 从 TLS record (0x16 0x03 ...) 开始；返回 dict 或 None。"""
    if len(p) < 9 or p[0] != 0x16 or p[1] != 0x03:
        return None
    rec_len = struct.unpack(">H", p[3:5])[0]
    rec = p[5:5 + rec_len]
    if len(rec) < 4 or rec[0] != 0x01:
        return None
    hs_len = int.from_bytes(rec[1:4], "big")
    b = rec[4:4 + hs_len]
    if len(b) < 38:
        return None
    ver = struct.unpack(">H", b[0:2])[0]
    off = 2 + 32  # version + random
    if off >= len(b):
        return None
    sid_len = b[off]; off += 1 + sid_len
    if off + 2 > len(b):
        return None
    cs_len = struct.unpack(">H", b[off:off + 2])[0]; off += 2 + cs_len
    if off >= len(b):
        return None
    comp_len = b[off]; off += 1 + comp_len
    sni, alpn, sup_ver = "", [], []
    if off + 2 <= len(b):
        ext_total = struct.unpack(">H", b[off:off + 2])[0]; off += 2
        ext_end = min(len(b), off + ext_total)
        while off + 4 <= ext_end:
            etype, elen = struct.unpack(">HH", b[off:off + 4]); off += 4
            ed = b[off:off + elen]; off += elen
            if etype == 0x0000 and len(ed) >= 5:  # server_name
                lst_len = struct.unpack(">H", ed[0:2])[0]
                p2 = 2
                while p2 + 3 <= min(len(ed), 2 + lst_len):
                    ntype = ed[p2]; nlen = struct.unpack(">H", ed[p2 + 1:p2 + 3])[0]
                    nm = ed[p2 + 3:p2 + 3 + nlen]
                    if ntype == 0:
                        sni = nm.decode("ascii", "replace"); break
                    p2 += 3 + nlen
            elif etype == 0x0010 and len(ed) >= 2:  # ALPN
                l2 = struct.unpack(">H", ed[0:2])[0]
                p2 = 2
                while p2 < min(len(ed), 2 + l2):
                    n = ed[p2]; alpn.append(ed[p2 + 1:p2 + 1 + n].decode("ascii", "replace")); p2 += 1 + n
            elif etype == 0x002b and len(ed) >= 1:  # supported_versions
                n = ed[0]
                for i in range(0, min(n, len(ed) - 1), 2):
                    sup_ver.append(struct.unpack(">H", ed[1 + i:3 + i])[0])
    return {"tls_version": "0x%04x" % ver, "version_name": TLS_VERSIONS.get(ver, "?"), "sni": sni, "alpn": alpn,
            "supported_versions": ["0x%04x" % v for v in sup_ver]}


def main():
    ap = argparse.ArgumentParser(description="从 pcap 的 TLS ClientHello 提取 SNI 域名 / ALPN / TLS 版本（加密流量也能看域名）",
                                 epilog="示例: tls_sni.py --file capture.pcap --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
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
        rows = list(iter_tcp_payload(data))
    except Exception as e:
        return fail("解析失败: %s" % e)
    seen, hellos = set(), []
    for payload in rows:
        r = parse_client_hello(payload)
        if not r:
            continue
        sig = (r["sni"], tuple(r["alpn"]), r["tls_version"])
        if sig in seen:
            continue
        seen.add(sig)
        hellos.append(r)
    log = ["[TLS SNI] 识别 ClientHello %d 个（去重）" % len(hellos)]
    for h in hellos[:40]:
        log.append("  SNI=%-40s 版本=%s ALPN=%s supported=%s" % (h["sni"] or "(无 SNI)", h["version_name"], ",".join(h["alpn"]) or "-", ",".join(h["supported_versions"]) or "-"))
    if not hellos:
        log.append("  （没有找到 TLS ClientHello；可能不是 TLS 或端口非明文握手）")
    payload = {"ok": True, "count": len(hellos), "hellos": hellos[:40], "sni_list": sorted({h["sni"] for h in hellos if h["sni"]})}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())