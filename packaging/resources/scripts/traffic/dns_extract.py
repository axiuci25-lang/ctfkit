#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dns_extract.py — 提取 pcap 里的 DNS 查询/应答并标记疑似 DNS 隧道（CTFkit · 流量分析原创 · 第 14 轮）

解析 UDP 53 端口的 DNS 报文：问题名/类型、应答记录（A/AAAA/CNAME/NS/TXT/PTR…）；
启发式标记可疑域名：超长标签(>=20)/超长总长(>=45)/标签数很多/高熵+base32/base64 字符集/TXT 携带长串。

用法示例：
    python scripts/traffic/dns_extract.py --file capture.pcap
    python scripts/traffic/dns_extract.py --file capture.pcap --json
"""
import argparse
import json
import math
import os
import socket
import struct
import sys

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}
B32 = set("abcdefghijklmnopqrstuvwxyz234567=")
B64 = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-")


def iter_udp53(data: bytes):
    """产出 UDP 载荷里端口为 53 的字节串（pcap/pcapng，Ethernet/Raw IP）。"""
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
        endian = "<" if magic[0] in (0xd4, 0x4d) else ">"
        lt = struct.unpack(endian + "I", data[20:24])[0]
        off = 24
        while off + 16 <= len(data):
            _s, _u, cap, _o = struct.unpack(endian + "IIII", data[off:off + 16])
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
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        ip = ip[:total] if 20 <= total <= len(ip) else ip
        if len(ip) < ihl + 8:
            continue
        sp, dp, ulen = struct.unpack(">HHH", ip[ihl:ihl + 6])
        if 53 not in (sp, dp):
            continue
        yield ip[ihl + 8:ihl + max(8, ulen)]


def read_name(msg: bytes, off: int):
    labels, jumped, end, seen = [], False, off, 0
    while off < len(msg) and seen < 40:
        seen += 1
        l = msg[off]
        if l == 0:
            if not jumped:
                end = off + 1
            break
        if l & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                break
            ptr = ((l & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = ptr
            continue
        off += 1
        labels.append(msg[off:off + l].decode("latin-1", "replace"))
        off += l
        if not jumped:
            end = off
    return ".".join(labels), end


def entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def suspicious(name: str):
    reasons = []
    labels = [x for x in name.split(".") if x]
    if any(len(x) >= 20 for x in labels):
        reasons.append("超长标签(>=20)")
    if len(name) >= 45:
        reasons.append("域名总长>=45")
    if labels and labels[0]:
        lab = labels[0].replace("-", "").replace("_", "")
        if len(lab) >= 12 and len(labels) >= 3:
            ratio = sum(ch in B32 for ch in lab) / len(lab)
            if ratio > 0.92 and entropy(lab) >= 3.6:
                reasons.append("首标签像 base32/hex 编码且多级子域")
            elif ratio > 0.92 and len(lab) >= 16:
                reasons.append("首标签字符集集中(base32 风格)")
        if len(lab) >= 12:
            r64 = sum(ch in B64 for ch in lab) / len(lab)
            if r64 > 0.95 and entropy(lab) >= 4.2:
                reasons.append("首标签熵高(%.2f)像 base64 载荷" % entropy(lab))
    return reasons


def parse_dns(msg: bytes):
    if len(msg) < 12:
        return None
    _id, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    off, queries, answers = 12, [], []
    for _ in range(qd):
        name, off = read_name(msg, off)
        if off + 4 > len(msg):
            break
        qt, qc = struct.unpack(">HH", msg[off:off + 4]); off += 4
        queries.append({"name": name, "type": TYPES.get(qt, str(qt))})
    for _ in range(an + ns + ar):
        name, off = read_name(msg, off)
        if off + 10 > len(msg):
            break
        rt, rc, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10]); off += 10
        rdata = msg[off:off + rdlen]; off += rdlen
        t = TYPES.get(rt, str(rt))
        if rt == 1 and len(rdata) == 4:
            val = socket.inet_ntoa(rdata)
        elif rt == 28 and len(rdata) == 16:
            val = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rt in (2, 5, 12):
            val, _ = read_name(msg, off - rdlen)
        elif rt == 16:
            parts, p = [], 0
            while p < len(rdata):
                ln = rdata[p]; parts.append(rdata[p + 1:p + 1 + ln].decode("latin-1", "replace")); p += 1 + ln
            val = "".join(parts)
        else:
            val = rdata.hex()
        answers.append({"name": name, "type": t, "ttl": ttl, "data": val})
    return {"id": _id, "qr": (flags >> 15) & 1, "queries": queries, "answers": answers}


def main():
    ap = argparse.ArgumentParser(description="提取 pcap 里的 DNS 查询/应答并标记疑似 DNS 隧道域名",
                                 epilog="示例: dns_extract.py --file capture.pcap --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--max", type=int, default=30, help="每类最多列出条数（默认 30）")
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
        msgs = list(iter_udp53(data))
    except Exception as e:
        return fail("解析失败: %s" % e)
    queries, answers, suspicious_rows, flags = [], [], [], set()
    seen_susp = set()
    for m in msgs:
        r = parse_dns(m)
        if not r:
            continue
        for q in r["queries"]:
            rs = suspicious(q["name"])
            if rs and q["name"] not in seen_susp:
                seen_susp.add(q["name"])
                suspicious_rows.append({"name": q["name"], "reasons": rs})
            if "flag{" in q["name"].lower() or "ctf{" in q["name"].lower():
                flags.add(q["name"])
            if r["qr"] == 0:  # 只把真正的查询（QR=0）计入查询列表；响应里回显的问题段不重复算
                queries.append(q)
        for ans in r["answers"]:
            answers.append(ans)
            rs = suspicious(ans["name"])
            if rs and ans["name"] not in seen_susp:
                seen_susp.add(ans["name"])
                suspicious_rows.append({"name": ans["name"], "reasons": rs})
            if ans["type"] == "TXT" and len(ans["data"]) >= 24:
                suspicious_rows.append({"name": ans["name"] + " [TXT]", "reasons": ["TXT 应答携带长串(%d)" % len(ans["data"])]})
            if "flag{" in ans["data"].lower():
                flags.add(ans["data"])
    log = ["[DNS 提取] UDP53 报文 %d 个 | 查询 %d | 应答 %d | 可疑 %d" % (len(msgs), len(queries), len(answers), len(suspicious_rows))]
    for q in queries[:a.max]:
        log.append("  ? %s %s" % (q["name"], q["type"]))
    for x in answers[:a.max]:
        log.append("  ! %s %s %s" % (x["name"], x["type"], x["data"][:80]))
    for s in suspicious_rows[:a.max]:
        log.append("  [可疑] %s  <- %s" % (s["name"], "; ".join(s["reasons"])))
    for fl in sorted(flags)[:a.max]:
        log.append("  [flag?] %s" % fl)
    payload = {"ok": True, "messages": len(msgs), "query_count": len(queries), "answer_count": len(answers),
               "queries": queries[:a.max], "answers": answers[:a.max], "suspicious": suspicious_rows[:a.max],
               "flag_like": sorted(flags)[:a.max]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())