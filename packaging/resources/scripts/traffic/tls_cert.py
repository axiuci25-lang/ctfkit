#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tls_cert.py — 从 pcap 的 TLS 握手里提取并解析服务器证书（CN / SAN / 有效期 / SHA256 指纹）（CTFkit · 流量分析原创 · 第 20 轮）

TLS 握手（Certificate 消息，handshake type 11）里服务器证书是明文 DER：
证书的 CN / SAN 里经常藏着域名线索甚至 flag（比如 SAN 里的 flag.example.com）。本工具按流方向拼接 TCP 载荷，
逐个 TLS record 解析 handshake，找到 Certificate 消息后做最小 DER 解析：subject CN、issuer CN、
notBefore/notAfter、SAN dNSName 列表、自签判断、SHA256 指纹。仅支持 TLS1.2 及以下的明文握手（TLS1.3 证书是加密的）。

用法示例：
    python scripts/traffic/tls_cert.py --file capture.pcap
    python scripts/traffic/tls_cert.py --file capture.pcap --json
"""
import argparse
import hashlib
import json
import os
import re
import socket
import struct
import sys

OID_CN = b"\x55\x04\x03"
OID_SAN = b"\x55\x1d\x11"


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
            yield socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), struct.unpack(">H", ip[ihl:ihl + 2])[0], struct.unpack(">H", ip[ihl + 2:ihl + 4])[0], payload


def der_tlv(b: bytes, off: int):
    if off + 2 > len(b):
        raise ValueError("DER 截断")
    tag = b[off]; l = b[off + 1]; h = 2
    if l & 0x80:
        n = l & 0x7F
        if off + 2 + n > len(b) or n == 0 or n > 4:
            raise ValueError("DER 长度非法")
        l = int.from_bytes(b[off + 2:off + 2 + n], "big"); h = 2 + n
    if off + h + l > len(b):
        raise ValueError("DER 内容越界")
    return tag, b[off + h:off + h + l], off + h + l


def der_children(val: bytes):
    out, off = [], 0
    while off < len(val):
        tag, v, off = der_tlv(val, off)
        out.append((tag, v))
    return out


def der_str(tag, v):
    if tag == 0x1E:  # BMPString
        return v.decode("utf-16-be", "replace")
    return v.decode("utf-8", "replace") if tag == 0x0C else v.decode("latin-1", "replace")


def name_cn(val: bytes):
    try:
        for tag, rdn in der_children(val):
            if tag != 0x31:
                continue
            for t2, atv in der_children(rdn):
                if t2 != 0x30:
                    continue
                parts = der_children(atv)
                if len(parts) >= 2 and parts[0][0] == 0x06 and parts[0][1] == OID_CN:
                    return der_str(parts[1][0], parts[1][1])
    except Exception:
        pass
    return ""


def parse_cert(der: bytes):
    tag, cert, _ = der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("不是 X.509 SEQUENCE")
    top = der_children(cert)
    tbs = der_children(top[0][1])
    i = 0
    if tbs and tbs[0][0] == 0xA0:  # version [0]
        i = 1
    # serial(0x02) sigalg(0x30) issuer(0x30) validity(0x30) subject(0x30) spki(0x30)
    issuer_val = tbs[i + 2][1]
    validity_val = tbs[i + 3][1]
    subject_val = tbs[i + 4][1]
    times = [der_str(t, v) for t, v in der_children(validity_val)]
    nb, na = (times + ["", ""])[0], (times + ["", ""])[1]
    sans = []
    for t, v in tbs[i + 5:]:
        if t == 0xA3:
            try:
                seq = der_children(v)[0][1]
                for et, ev in der_children(seq):
                    if et != 0x30:
                        continue
                    ep = der_children(ev)
                    if ep and ep[0][1] == OID_SAN:
                        # extnValue 是包着 GeneralNames SEQUENCE 的 OCTET STRING
                        inner = ep[-1][1]
                        gn_tag, gn, _ = der_tlv(inner, 0)
                        for gt, gv in der_children(gn):
                            if gt == 0x82:
                                sans.append(gv.decode("ascii", "replace"))
            except Exception:
                pass
    scn, icn = name_cn(subject_val), name_cn(issuer_val)
    return {"sha256": hashlib.sha256(der).hexdigest(), "subject_cn": scn, "issuer_cn": icn,
            "not_before": nb, "not_after": na, "san": sans, "self_signed": scn == icn and bool(scn),
            "der_len": len(der)}


def cert_ders_from_stream(stream: bytes):
    out = []
    off = 0
    while off + 5 <= len(stream):
        if stream[off] not in (0x14, 0x15, 0x16, 0x17) or stream[off + 1] != 0x03:
            off += 1
            continue
        rlen = struct.unpack(">H", stream[off + 3:off + 5])[0]
        if rlen == 0 or off + 5 + rlen > len(stream):
            break
        rtype, body = stream[off], stream[off + 5:off + 5 + rlen]
        off += 5 + rlen
        if rtype != 0x16:
            continue
        p = 0
        while p + 4 <= len(body):
            ht = body[p]
            hl = int.from_bytes(body[p + 1:p + 4], "big")
            if p + 4 + hl > len(body):
                break
            hs = body[p + 4:p + 4 + hl]
            p += 4 + hl
            if ht != 0x0B or len(hs) < 3:
                continue
            total = int.from_bytes(hs[0:3], "big")
            q = 3
            end = min(len(hs), 3 + total)
            while q + 3 <= end:
                cl = int.from_bytes(hs[q:q + 3], "big")
                q += 3
                if cl == 0 or q + cl > len(hs):
                    break
                out.append(hs[q:q + cl])
                q += cl
    return out


def main():
    ap = argparse.ArgumentParser(description="从 pcap 的 TLS 握手里提取并解析服务器证书（CN/SAN/有效期/SHA256）",
                                 epilog="示例: tls_cert.py --file capture.pcap --json")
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
        streams = {}
        for src, dst, sport, dport, payload in iter_tcp(data):
            streams.setdefault((src, sport, dst, dport), []).append(payload)
    except Exception as e:
        return fail("解析失败: %s" % e)

    certs, seen, parse_err = [], set(), 0
    for key, parts in streams.items():
        stream = b"".join(parts)
        if 0x16 not in stream or 0x0B not in stream:
            continue
        for der in cert_ders_from_stream(stream):
            fp = hashlib.sha256(der).hexdigest()
            if fp in seen:
                continue
            seen.add(fp)
            try:
                c = parse_cert(der)
                c["flow"] = "%s:%d -> %s:%d" % key
                certs.append(c)
            except Exception:
                parse_err += 1
    hints = []
    for c in certs:
        for s in [c["subject_cn"]] + c["san"]:
            if re.search(r"flag|ctf|key|secret|admin|internal", s or "", re.I):
                hints.append(s)
    log = ["[TLS 证书] 提取到 %d 张证书（解析失败 %d）" % (len(certs), parse_err)]
    for c in certs:
        log.append("  subject_cn=%s issuer_cn=%s 自签=%s 有效 %s ~ %s" % (
            c["subject_cn"] or "-", c["issuer_cn"] or "-", "是" if c["self_signed"] else "否", c["not_before"], c["not_after"]))
        if c["san"]:
            log.append("    SAN: %s" % ", ".join(c["san"]))
        log.append("    sha256=%s" % c["sha256"])
    if hints:
        log.append("  [!] 名称里带敏感词: %s" % ", ".join(sorted(set(hints))))
    if not certs:
        log.append("  （没找到明文 TLS Certificate 握手；TLS1.3 的证书是加密的，抓不到就要找 key/导出 SSLKEYLOGFILE）")
    payload = {"ok": True, "count": len(certs), "certs": certs, "hints": sorted(set(hints)), "parse_errors": parse_err}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())