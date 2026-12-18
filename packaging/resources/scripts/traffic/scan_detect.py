#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scan_detect.py — 端口扫描检测：按源 IP 统计被探测的不同目的端口数（CTFkit · 流量分析原创 · 第 16 轮）

扫描器（nmap/masscan/自写脚本）的特征：一个源 IP 短时间对同一目的 IP 的很多端口发 SYN（往往只有 SYN 或 RST 回包）。
本工具统计每个 (src → dst) 对的：不同目的端口集合、包数、纯 SYN 包（SYN=1 且 ACK=0）数、RST 数；
目的端口数 ≥ --threshold（默认 10）或纯 SYN 比例很高（≥ 0.8 且包数 ≥ 10）的标为可疑扫描源。

用法示例：
    python scripts/traffic/scan_detect.py --file capture.pcap
    python scripts/traffic/scan_detect.py --file capture.pcap --threshold 8 --json
"""
import argparse
import json
import os
import socket
import struct
import sys


def iter_tcp_flags(data: bytes):
    """产出 (src, dst, sport, dport, flags)。"""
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
        src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
        flags = ip[ihl + 13]
        yield src, dst, sp, dp, flags


def main():
    ap = argparse.ArgumentParser(description="端口扫描检测：按 (src→dst) 统计探测的不同端口数/纯 SYN 比例，标可疑扫描源",
                                 epilog="示例: scan_detect.py --file capture.pcap --threshold 10 --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--threshold", type=int, default=10, help="不同目的端口数达到多少算扫描（默认 10）")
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
        rows = list(iter_tcp_flags(data))
    except Exception as e:
        return fail("解析失败: %s" % e)
    pairs, scans = {}, []
    for src, dst, sp, dp, flags in rows:
        syn = bool(flags & 0x02) and not (flags & 0x10)
        rst = bool(flags & 0x04)
        st = pairs.setdefault((src, dst), {"ports": set(), "packets": 0, "syn_only": 0, "rst": 0})
        st["packets"] += 1
        st["ports"].add(dp)
        if syn:
            st["syn_only"] += 1
        if rst:
            st["rst"] += 1
    for (src, dst), st in pairs.items():
        nports = len(st["ports"])
        syn_ratio = st["syn_only"] / st["packets"] if st["packets"] else 0
        reason = []
        if nports >= a.threshold:
            reason.append("探测 %d 个不同端口(≥%d)" % (nports, a.threshold))
        if st["packets"] >= 10 and syn_ratio >= 0.8:
            reason.append("纯 SYN 比例 %.0f%%" % (syn_ratio * 100))
        scans.append({"src": src, "dst": dst, "packets": st["packets"], "ports_count": nports,
                      "ports": sorted(st["ports"])[:40], "syn_only": st["syn_only"], "rst": st["rst"],
                      "syn_ratio": round(syn_ratio, 3), "suspicious": bool(reason), "reasons": reason})
    suspicious = [s for s in scans if s["suspicious"]]
    suspicious.sort(key=lambda s: -s["ports_count"])
    log = ["[扫描检测] TCP 包 %d 个 | (src→dst) 对 %d 个 | 阈值 %d 端口 | 可疑扫描源 %d 个" % (len(rows), len(pairs), a.threshold, len(suspicious))]
    for s in suspicious[:15]:
        log.append("  [扫描?] %s → %s  %d 包 / %d 端口 / SYN-only %d / RST %d  （%s）" % (
            s["src"], s["dst"], s["packets"], s["ports_count"], s["syn_only"], s["rst"], "；".join(s["reasons"])))
        log.append("        端口: %s%s" % (s["ports"][:20], " …" if s["ports_count"] > 20 else ""))
    if not suspicious:
        log.append("  （没有源 IP 达到扫描阈值；正常会话 Top: %s）" % ", ".join(
            "%s→%s(%d 端口)" % (s["src"], s["dst"], s["ports_count"]) for s in sorted(scans, key=lambda x: -x["ports_count"])[:3]))
    payload = {"ok": True, "tcp_packets": len(rows), "pairs": len(pairs), "threshold": a.threshold,
               "scanners": suspicious[:30], "all_pairs": scans[:60]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())