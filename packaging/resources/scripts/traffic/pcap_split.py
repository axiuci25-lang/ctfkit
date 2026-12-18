#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pcap_split.py — 按条件过滤/切分 pcap（CTFkit · 流量分析原创 · 第 14 轮）

把大包按 --proto / --host / --port / --contains 过滤后另存一个小 pcap（经典格式，24 字节全局头 + 逐包记录），
方便把「那几个可疑包」单独交给其他工具反复看。输入兼容 pcap（经典）与 pcapng(EPB)，输出统一写经典 pcap。

用法示例：
    python scripts/traffic/pcap_split.py --file big.pcap --proto udp --port 53 --out dns.pcap
    python scripts/traffic/pcap_split.py --file big.pcap --host 10.0.0.5 --contains flag --out hit.pcap --json
"""
import argparse
import json
import os
import struct
import sys

PROTOS = ("tcp", "udp", "icmp", "arp", "ip", "any")


def load_packets(data: bytes):
    """返回 (linktype, [(ts_sec, ts_usec, orig_len, pkt_bytes), ...])。"""
    if len(data) < 4:
        raise ValueError("文件太短")
    magic = data[:4]
    out = []
    if magic == b"\x0a\x0d\x0d\x0a":
        off, lt, resol = 0, 1, 1000000
        while off + 12 <= len(data):
            bt, bl = struct.unpack("<II", data[off:off + 8])
            if bl < 12 or off + bl > len(data):
                break
            body = data[off + 8:off + bl - 4]
            if bt == 1 and len(body) >= 8:
                lt = struct.unpack("<H", body[:2])[0]
            elif bt == 6 and len(body) >= 20:
                _i, hi, lo, cap, orig = struct.unpack("<IIIII", body[:20])
                ts = (hi << 32 | lo) / 1e6
                out.append((int(ts), int((ts - int(ts)) * 1e6), orig, body[20:20 + cap]))
            off += bl
        return lt, out
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian, nano = "<", magic == b"\x4d\x3c\xb2\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian, nano = ">", magic == b"\xa1\xb2\x3c\x4d"
    else:
        raise ValueError("不是 pcap/pcapng")
    lt = struct.unpack(endian + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        sec, sub, cap, orig = struct.unpack(endian + "IIII", data[off:off + 16])
        pkt = data[off + 16:off + 16 + cap]
        if len(pkt) < cap:
            break
        out.append((sec, sub // 1000 if nano else sub, orig, pkt))
        off += 16 + cap
    return lt, out


def classify(pkt: bytes, lt: int):
    """返回 (proto, sip, dip, sport, dport)。"""
    import socket
    if lt in (101, 12, 228):
        ip = pkt
    elif len(pkt) >= 14:
        et = struct.unpack(">H", pkt[12:14])[0]
        o = 14
        while et in (0x8100, 0x88A8) and len(pkt) >= o + 4:
            et = struct.unpack(">H", pkt[o + 2:o + 4])[0]; o += 4
        if et == 0x0806:
            return "arp", None, None, None, None
        if et != 0x0800:
            return "other", None, None, None, None
        ip = pkt[o:]
    else:
        return "other", None, None, None, None
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return "ipv6/other", None, None, None, None
    ihl = (ip[0] & 0x0F) * 4
    sip, dip = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    p = ip[9]
    proto = {1: "icmp", 6: "tcp", 17: "udp"}.get(p, "ip")
    sp = dp = None
    if p in (6, 17) and len(ip) >= ihl + 4:
        sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
    return proto, sip, dip, sp, dp


def write_pcap(path: str, lt: int, pkts):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, lt))
        for sec, usec, orig, pkt in pkts:
            f.write(struct.pack("<IIII", sec & 0xFFFFFFFF, usec & 0xFFFFFFFF, len(pkt), orig or len(pkt)))
            f.write(pkt)


def main():
    ap = argparse.ArgumentParser(description="按协议/主机/端口/载荷关键字过滤 pcap，另存为小 pcap",
                                 epilog="示例: pcap_split.py --file big.pcap --proto tcp --port 80 --out http.pcap --json")
    ap.add_argument("--file", required=True, help="输入 pcap / pcapng")
    ap.add_argument("--out", required=True, help="输出 pcap 路径（经典格式）")
    ap.add_argument("--proto", default="any", choices=PROTOS, help="协议过滤（默认 any）")
    ap.add_argument("--host", default="", help="主机过滤（源或目的 IP 等于它）")
    ap.add_argument("--port", type=int, default=0, help="端口过滤（源或目的端口，0=不过滤）")
    ap.add_argument("--contains", default="", help="载荷包含该字节串（不区分大小写）")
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
        lt, pkts = load_packets(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    needle = a.contains.encode("utf-8", "ignore").lower() if a.contains else b""
    kept = []
    for sec, usec, orig, pkt in pkts:
        proto, sip, dip, sp, dp = classify(pkt, lt)
        if a.proto != "any" and proto != a.proto:
            continue
        if a.host and a.host not in (sip, dip):
            continue
        if a.port and a.port not in (sp, dp):
            continue
        if needle and needle not in pkt.lower():
            continue
        kept.append((sec, usec, orig, pkt))
    outdir = os.path.dirname(os.path.abspath(a.out))
    if outdir and not os.path.isdir(outdir):
        return fail("输出目录不存在: %s" % outdir, 2)
    try:
        write_pcap(a.out, lt, kept)
    except Exception as e:
        return fail("写文件失败: %s" % e)
    size = os.path.getsize(a.out)
    log = ["[pcap 过滤] 输入 %d 包 → 命中 %d 包 → %s（%d 字节，linktype=%d）" % (len(pkts), len(kept), a.out, size, lt),
           "  条件: proto=%s host=%s port=%s contains=%s" % (a.proto, a.host or "-", a.port or "-", a.contains or "-")]
    payload = {"ok": True, "total": len(pkts), "matched": len(kept), "out": a.out, "out_bytes": size, "linktype": lt,
               "filter": {"proto": a.proto, "host": a.host, "port": a.port, "contains": a.contains}}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())