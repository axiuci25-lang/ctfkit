#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""arp_scan.py — ARP 包统计与 ARP 欺骗/中间人检测（CTFkit · 流量分析原创 · 第 16 轮）

解析 pcap 里的 ARP（Ethernet 0x0806）包：请求/应答计数、IP → MAC 映射表；
若同一个 IP 被多个不同 MAC 声称（典型 ARP 欺骗/中间人）会标为 suspicious；可选 --host 追踪某个 IP。

用法示例：
    python scripts/traffic/arp_scan.py --file capture.pcap
    python scripts/traffic/arp_scan.py --file capture.pcap --json
"""
import argparse
import json
import os
import socket
import struct
import sys

OPS = {1: "request", 2: "reply", 3: "rarp-request", 4: "rarp-reply"}


def iter_arp(data: bytes):
    """产出 (op, sender_ip, sender_mac, target_ip, target_mac)。"""
    if len(data) < 4:
        raise ValueError("文件太短")
    magic = data[:4]
    pkts = []
    if magic == b"\x0a\x0d\x0d\x0a":
        off = 0
        while off + 12 <= len(data):
            bt, bl = struct.unpack("<II", data[off:off + 8])
            if bl < 12 or off + bl > len(data):
                break
            body = data[off + 8:off + bl - 4]
            if bt == 6 and len(body) >= 20:
                pkts.append(body[20:20 + struct.unpack("<I", body[12:16])[0]])
            off += bl
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        en = "<" if magic[0] in (0xd4, 0x4d) else ">"
        off = 24
        while off + 16 <= len(data):
            _s, _u, cap, _o = struct.unpack(en + "IIII", data[off:off + 16])
            pkts.append(data[off + 16:off + 16 + cap])
            off += 16 + cap
    else:
        raise ValueError("不是 pcap/pcapng")
    for pkt in pkts:
        if len(pkt) < 14 + 28 or struct.unpack(">H", pkt[12:14])[0] != 0x0806:
            continue
        a = pkt[14:42]
        htype, ptype, hlen, plen, op = struct.unpack(">HHBBH", a[:8])
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
            continue
        sha = ":".join("%02x" % b for b in a[8:14])
        spa = socket.inet_ntoa(a[14:18])
        tha = ":".join("%02x" % b for b in a[18:24])
        tpa = socket.inet_ntoa(a[24:28])
        yield op, spa, sha, tpa, tha


def main():
    ap = argparse.ArgumentParser(description="ARP 包统计 + IP→MAC 映射 + ARP 欺骗（同一 IP 多个 MAC）检测",
                                 epilog="示例: arp_scan.py --file capture.pcap --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--host", default="", help="只关注这个 IP 作为 sender 或 target 的记录")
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
        rows = list(iter_arp(data))
    except Exception as e:
        return fail("解析失败: %s" % e)
    ops, mappings, events = {"request": 0, "reply": 0}, {}, []
    for op, spa, sha, tpa, tha in rows:
        if a.host and a.host not in (spa, tpa):
            continue
        name = OPS.get(op, str(op))
        ops[name] = ops.get(name, 0) + 1
        mappings.setdefault(spa, [])
        if sha not in mappings[spa]:
            mappings[spa].append(sha)
        events.append({"op": name, "sender_ip": spa, "sender_mac": sha, "target_ip": tpa, "target_mac": tha})
    suspicious = [{"ip": ip, "macs": macs} for ip, macs in mappings.items() if len(macs) > 1]
    ip_to_macs = {ip: macs for ip, macs in mappings.items() if len(macs) == 1}
    log = ["[ARP 扫描] ARP 包 %d 个 | request=%d reply=%d | 出现 IP %d 个 | 疑似 ARP 欺骗 %d 个" % (
        len(events), ops.get("request", 0), ops.get("reply", 0), len(mappings), len(suspicious))]
    for ip, macs in sorted(mappings.items()):
        log.append("  %-16s → %s%s" % (ip, ", ".join(macs), "  [!] 多个 MAC" if len(macs) > 1 else ""))
    for s in suspicious:
        log.append("  [可疑] %s 被 %d 个 MAC 声称: %s（典型 ARP 欺骗/中间人）" % (s["ip"], len(s["macs"]), ", ".join(s["macs"])))
    if not rows:
        log.append("  （没有 ARP 包）")
    payload = {"ok": True, "arp_packets": len(rows), "counts": ops, "mappings": {ip: macs for ip, macs in mappings.items()},
               "suspicious": suspicious, "events": events[:60]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())