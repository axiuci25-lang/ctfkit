#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""conv_stats.py — 流量会话（conversation）统计：每对端点的包数/字节/时间跨度/双向流量比（CTFkit · 流量分析原创 · 第 20 轮）

流量题第一步除了 pcap_summary 看全局，常常要看「谁和谁聊得最多、聊了多久、上下行比例」：
内网横向、反连 C2、大文件外传都能从会话表里一眼看出来。支持 pcap / pcapng（经典 pcap 大头/小头、以太网/IPv4）。

用法示例：
    python scripts/traffic/conv_stats.py --file capture.pcap
    python scripts/traffic/conv_stats.py --file capture.pcap --top 10 --json
"""
import argparse
import json
import os
import socket
import struct
import sys


def iter_ipv4(data: bytes):
    """yield (ts, proto, src, dst, sport, dport, payload_len, total_len)"""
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
                ts = (struct.unpack("<I", body[4:8])[0] << 32 | struct.unpack("<I", body[0:4])[0]) / 1e6
                cap = struct.unpack("<I", body[12:16])[0]
                pkts.append((ts, lt, body[20:20 + cap]))
            off += bl
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        en = "<" if magic[0] in (0xd4, 0x4d) else ">"
        lt = struct.unpack(en + "I", data[20:24])[0]
        off = 24
        while off + 16 <= len(data):
            s, u, cap, _o = struct.unpack(en + "IIII", data[off:off + 16])
            pkts.append((s + u / 1e6, lt, data[off + 16:off + 16 + cap]))
            off += 16 + cap
    else:
        raise ValueError("不是 pcap/pcapng")
    for ts, lt, pkt in pkts:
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
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        proto = ip[9]
        src = socket.inet_ntoa(ip[12:16]); dst = socket.inet_ntoa(ip[16:20])
        if proto == 6 and len(ip) >= ihl + 20:
            sport, dport = struct.unpack(">HH", ip[ihl:ihl + 4])
        elif proto == 17 and len(ip) >= ihl + 8:
            sport, dport = struct.unpack(">HH", ip[ihl:ihl + 4])
        else:
            sport = dport = 0
        yield ts, proto, src, dst, sport, dport, total


def main():
    ap = argparse.ArgumentParser(description="pcap 会话统计：每对端点的包数 / 字节 / 持续时间 / 双向比",
                                 epilog="示例: conv_stats.py --file capture.pcap --top 10 --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--top", type=int, default=20, help="按字节数输出前 N 条会话（默认 20）")
    ap.add_argument("--proto", default="", help="只看某协议：tcp / udp（默认全部）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    want = a.proto.strip().lower()
    if want and want not in ("tcp", "udp"):
        return fail("--proto 只能是 tcp 或 udp")
    try:
        with open(a.file, "rb") as f:
            data = f.read()
        pkts = list(iter_ipv4(data))
    except Exception as e:
        return fail("解析失败: %s" % e)

    flows = {}
    total_pkts = 0
    for ts, proto, src, dst, sport, dport, total in pkts:
        pname = {6: "TCP", 17: "UDP"}.get(proto, "IP%d" % proto)
        if want and pname != want.upper():
            continue
        total_pkts += 1
        ep_a = "%s:%d" % (src, sport); ep_b = "%s:%d" % (dst, dport)
        if ep_a <= ep_b:
            key = (pname, ep_a, ep_b); fwd = True
        else:
            key = (pname, ep_b, ep_a); fwd = False
        fl = flows.setdefault(key, {"packets": 0, "bytes": 0, "first": ts, "last": ts, "a_to_b": 0, "b_to_a": 0})
        fl["packets"] += 1
        fl["bytes"] += total
        fl["first"] = min(fl["first"], ts); fl["last"] = max(fl["last"], ts)
        if fwd:
            fl["a_to_b"] += total
        else:
            fl["b_to_a"] += total

    rows = []
    for (pname, ep_a, ep_b), fl in flows.items():
        rows.append({
            "flow": "%s %s <-> %s" % (pname, ep_a, ep_b), "proto": pname, "packets": fl["packets"], "bytes": fl["bytes"],
            "a_to_b_bytes": fl["a_to_b"], "b_to_a_bytes": fl["b_to_a"],
            "first": round(fl["first"], 3), "last": round(fl["last"], 3), "duration": round(fl["last"] - fl["first"], 3),
        })
    rows.sort(key=lambda r: (-r["bytes"], r["flow"]))
    top = rows[:max(1, a.top)]
    log = ["[会话统计] 包=%d 会话=%d（按字节 Top %d）" % (total_pkts, len(rows), len(top))]
    for r in top:
        log.append("  %-48s pkts=%-5d bytes=%-8d 时长=%7.2fs  ↓a→b=%-7d b→a=%-7d" % (
            r["flow"], r["packets"], r["bytes"], r["duration"], r["a_to_b_bytes"], r["b_to_a_bytes"]))
    if not rows:
        log.append("  （没有匹配的 IPv4 TCP/UDP 会话）")
    payload = {"ok": True, "total_packets": total_pkts, "flow_count": len(rows), "flows": top}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())