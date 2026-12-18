#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pcap_summary.py — pcap/pcapng 流量总览（CTFkit · 流量分析 traffic 方向原创 · 第 14 轮）

首看一个流量包时用：统计包数 / 时间范围 / 协议分布 / 会话 Top / 端口 Top / 说话人 Top。
支持经典 pcap（微秒/纳秒、大小端）与 pcapng（EPB）；链路层支持 Ethernet(1)、Raw IP(101/12)。

用法示例：
    python scripts/traffic/pcap_summary.py --file capture.pcap
    python scripts/traffic/pcap_summary.py --file capture.pcap --top 8 --json
"""
import argparse
import json
import os
import socket
import struct
import sys


def iter_packets(data: bytes):
    """产出 (时间戳, 原始包字节, 链路类型)；返回 (生成器, 格式名)。"""
    if len(data) < 4:
        raise ValueError("文件太短")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":  # pcapng
        def gen_ng():
            off, linktype = 0, 1
            while off + 12 <= len(data):
                btype, blen = struct.unpack("<II", data[off:off + 8])
                if blen < 12 or off + blen > len(data):
                    break
                body = data[off + 8:off + blen - 4]
                if btype == 0x00000001 and len(body) >= 8:  # IDB
                    linktype = struct.unpack("<H", body[:2])[0]
                elif btype == 0x00000006 and len(body) >= 20:  # EPB
                    _if, ts_hi, ts_lo, cap_len, _orig = struct.unpack("<IIIII", body[:20])
                    yield (ts_hi << 32 | ts_lo) / 1e6, body[20:20 + cap_len], linktype
                off += blen
        return gen_ng(), "pcapng"
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian, nano = "<", magic == b"\x4d\x3c\xb2\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian, nano = ">", magic == b"\xa1\xb2\x3c\x4d"
    else:
        raise ValueError("不是 pcap/pcapng（magic=%s）" % magic.hex())
    linktype = struct.unpack(endian + "I", data[20:24])[0]

    def gen():
        off = 24
        while off + 16 <= len(data):
            ts_sec, ts_sub, cap_len, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
            pkt = data[off + 16:off + 16 + cap_len]
            if len(pkt) < cap_len:
                break
            yield ts_sec + ts_sub / (1e9 if nano else 1e6), pkt, linktype
            off += 16 + cap_len
    return gen(), "pcap (%s,%s)" % ("BE" if endian == ">" else "LE", "ns" if nano else "us")


def parse_pkt(pkt: bytes, linktype: int):
    """返回 dict 或 None：{ethertype, ip?, proto, sip, dip, sport, dport, l4len}。"""
    info = {"ethertype": None, "proto": None, "sip": None, "dip": None, "sport": None, "dport": None}
    if linktype in (101, 12, 228):  # Raw IP
        ip = pkt
    elif len(pkt) >= 14:
        et = struct.unpack(">H", pkt[12:14])[0]
        off = 14
        while et in (0x8100, 0x88A8) and len(pkt) >= off + 4:
            et = struct.unpack(">H", pkt[off + 2:off + 4])[0]
            off += 4
        info["ethertype"] = et
        if et == 0x0806:
            info["proto"] = "ARP"
            return info
        if et not in (0x0800, 0x86DD):
            info["proto"] = "other(0x%04x)" % et
            return info
        ip = pkt[off:]
    else:
        info["proto"] = "other"
        return info
    if not ip:
        return info
    ver = ip[0] >> 4
    if ver == 4 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl:
            return info
        info["sip"] = socket.inet_ntoa(ip[12:16])
        info["dip"] = socket.inet_ntoa(ip[16:20])
        p = ip[9]
        info["proto"] = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(p, "IP-other(%d)" % p)
        l4 = ip[ihl:]
        if p in (6, 17) and len(l4) >= 4:
            info["sport"], info["dport"] = struct.unpack(">HH", l4[:4])
    elif ver == 6 and len(ip) >= 40:
        info["sip"] = socket.inet_ntop(socket.AF_INET6, ip[8:24])
        info["dip"] = socket.inet_ntop(socket.AF_INET6, ip[24:40])
        info["proto"] = {6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(ip[6], "IPv6-other(%d)" % ip[6])
        l4 = ip[40:]
        if ip[6] in (6, 17) and len(l4) >= 4:
            info["sport"], info["dport"] = struct.unpack(">HH", l4[:4])
    else:
        info["proto"] = "IP-other"
    return info


def top(d, n, key_name="key"):
    rows = sorted(d.items(), key=lambda kv: (-kv[1][0] if isinstance(kv[1], list) else -kv[1]))
    out = []
    for k, v in rows[:n]:
        if isinstance(v, list):
            out.append({key_name: k, "packets": v[0], "bytes": v[1]})
        else:
            out.append({key_name: k, "packets": v})
    return out


def main():
    ap = argparse.ArgumentParser(description="pcap/pcapng 流量总览：协议分布 / Top 会话 / Top 端口 / Top 说话人",
                                 epilog="示例: pcap_summary.py --file capture.pcap --top 8 --json")
    ap.add_argument("--file", required=True, help="pcap 或 pcapng 文件")
    ap.add_argument("--top", type=int, default=5, help="每类 Top 条数（默认 5）")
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
        gen, fmt = iter_packets(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    proto, talk, flows, dports, sports = {}, {}, {}, {}, {}
    n = total = 0
    t0 = t1 = None
    for ts, pkt, lt in gen:
        n += 1
        total += len(pkt)
        t0 = ts if t0 is None or ts < t0 else t0
        t1 = ts if t1 is None or ts > t1 else t1
        info = parse_pkt(pkt, lt)
        p = info["proto"] or "other"
        proto[p] = proto.get(p, 0) + 1
        if info["sip"]:
            for ip in (info["sip"], info["dip"]):
                v = talk.setdefault(ip, [0, 0]); v[0] += 1; v[1] += len(pkt)
            fk = "%s:%s -> %s:%s [%s]" % (info["sip"], info["sport"] or "-", info["dip"], info["dport"] or "-", p)
            v = flows.setdefault(fk, [0, 0]); v[0] += 1; v[1] += len(pkt)
            if info["dport"] is not None:
                dports[info["dport"]] = dports.get(info["dport"], 0) + 1
                sports[info["sport"]] = sports.get(info["sport"], 0) + 1
    if n == 0:
        return fail("没有解析到任何数据包（文件损坏或为空）")
    top_ports = [{"port": k, "packets": v} for k, v in sorted(dports.items(), key=lambda kv: -kv[1])[:a.top]]
    log = ["[流量总览] %s | 格式 %s | %d 包 / %d 字节 | 时长 %.3fs" % (os.path.basename(a.file), fmt, n, total, (t1 - t0) if t0 is not None else 0),
           "  协议分布: " + ", ".join("%s=%d" % kv for kv in sorted(proto.items(), key=lambda kv: -kv[1])),
           "  Top 目的端口: " + ", ".join("%s(%d)" % (x["port"], x["packets"]) for x in top_ports),
           "  Top 说话人:"]
    for x in top(talk, a.top, "ip"):
        log.append("    %-16s %d 包 / %d 字节" % (x["ip"], x["packets"], x["bytes"]))
    log.append("  Top 会话:")
    for x in top(flows, a.top, "flow"):
        log.append("    %-52s %d 包 / %d 字节" % (x["flow"], x["packets"], x["bytes"]))
    payload = {"ok": True, "format": fmt, "packets": n, "total_bytes": total, "start": t0, "end": t1,
               "duration": round((t1 - t0) if t0 is not None else 0, 6), "protocols": proto,
               "top_talkers": top(talk, a.top, "ip"), "top_flows": top(flows, a.top, "flow"), "top_ports": top_ports}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())