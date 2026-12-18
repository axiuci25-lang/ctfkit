#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pcap_prefilter.py — 流量预筛（CTFkit · Misc 首批 5 个原创示范之一）

支持 pcap（经典，微秒/纳秒、大小端）与 pcapng（EPB 增强包块）；
对每个包做协议粗判（Ethernet → IPv4/IPv6/ARP，IPv4 → TCP/UDP/ICMP），
按 --filter 关键字在包的原始字节里做不区分大小写的子串搜索，并打印命中上下文（可打印字符）。

用法示例：
    python scripts/misc/pcap_prefilter.py --file capture.pcap
    python scripts/misc/pcap_prefilter.py --file capture.pcap --filter flag
    python scripts/misc/pcap_prefilter.py --file capture.pcap --filter pass --json
"""
import argparse
import json
import os
import struct
import sys

PROTO_BY_IP = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}


def iter_packets(data: bytes):
    """产出 (编号, 时间戳秒, 抓包长度, 原始长度, 包字节)；兼容 pcap / pcapng。返回 (生成器, 格式名)。"""
    if len(data) < 4:
        raise ValueError("文件太短")
    magic = data[:4]

    # ---- pcapng ----
    if magic == b"\x0a\x0d\x0d\x0a":
        def gen_ng():
            off, idx = 0, 0
            while off + 12 <= len(data):
                btype, blen = struct.unpack("<II", data[off:off + 8])
                if blen < 12 or off + blen > len(data):
                    break
                body = data[off + 8:off + blen - 4]
                if btype == 0x00000006 and len(body) >= 20:  # EPB
                    _ifid, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack("<IIIII", body[:20])
                    pkt = body[20:20 + cap_len]
                    idx += 1
                    yield idx, (ts_hi << 32 | ts_lo) / 1e6, cap_len, _orig_len, pkt
                off += blen
        return gen_ng(), "pcapng (EPB)"

    # ---- pcap 经典 ----
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError("不认识的抓包格式（魔数 %s）" % magic.hex())
    if len(data) < 24:
        raise ValueError("pcap 全局头不完整")
    linktype = struct.unpack(endian + "I", data[20:24])[0]

    def gen_pcap():
        off, idx = 24, 0
        while off + 16 <= len(data):
            ts_sec, ts_frac, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
            pkt = data[off + 16:off + 16 + incl]
            off += 16 + incl
            idx += 1
            yield idx, ts_sec + ts_frac / 1e6, incl, orig, pkt

    return gen_pcap(), "pcap classic (linktype=%d)" % linktype


def guess_proto(pkt: bytes) -> str:
    """按 Ethernet 头粗判协议；不是以太网就直接看 IP 版本。"""
    if len(pkt) >= 14:
        et = struct.unpack(">H", pkt[12:14])[0]
        if et == 0x0806:
            return "ARP"
        if et == 0x0800:
            if len(pkt) >= 24:
                return PROTO_BY_IP.get(pkt[23], "IPv4(%d)" % pkt[23])
            return "IPv4"
        if et == 0x86DD:
            if len(pkt) >= 21:
                return "IPv6/" + PROTO_BY_IP.get(pkt[20], str(pkt[20]))
            return "IPv6"
        if et == 0x8100:  # 802.1Q VLAN
            return "VLAN"
    if pkt and (pkt[0] >> 4) == 4 and len(pkt) >= 10:
        return "raw-IPv4/" + PROTO_BY_IP.get(pkt[9], str(pkt[9]))
    return "other"


def printable_context(pkt: bytes, needle: bytes, width: int = 28) -> str:
    low = pkt.lower()
    i = low.find(needle)
    if i < 0:
        return ""
    seg = pkt[max(0, i - width):i + len(needle) + width]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in seg)


def main():
    ap = argparse.ArgumentParser(description="pcap / pcapng 流量预筛：协议统计 + 关键字子串过滤（不依赖第三方库）",
                                 epilog="示例: pcap_prefilter.py --file capture.pcap --filter flag")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件路径")
    ap.add_argument("--filter", default="", help="关键字（不区分大小写的子串，在包原始字节里搜；留空只做统计）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if not os.path.isfile(a.file):
        print("[!] 文件不存在: %s" % a.file, file=sys.stderr)
        return 2
    data = open(a.file, "rb").read()
    try:
        it, fmt = iter_packets(data)
    except ValueError as ex:
        print("[!] %s" % ex, file=sys.stderr)
        return 2

    needle = a.filter.encode("utf-8").lower()
    total, total_bytes = 0, 0
    proto_count = {}
    matched = []
    for idx, ts, incl, orig, pkt in it:
        total += 1
        total_bytes += incl
        proto = guess_proto(pkt)
        proto_count[proto] = proto_count.get(proto, 0) + 1
        if needle and needle in pkt.lower():
            ctx = printable_context(pkt, needle)
            matched.append({"index": idx, "len": incl, "proto": proto, "context": ctx})

    lines = ["[文件] %s（%d 字节） 格式: %s" % (os.path.basename(a.file), len(data), fmt),
             "[统计] 共 %d 个包，抓包总字节 %d" % (total, total_bytes)]
    for proto, cnt in sorted(proto_count.items(), key=lambda x: -x[1]):
        lines.append("  %-12s %d 个（%.1f%%）" % (proto, cnt, 100.0 * cnt / total if total else 0))

    payload = {"ok": True, "file": a.file, "format": fmt, "packets": total, "bytes": total_bytes,
               "protocols": proto_count, "filter": a.filter, "matched": matched}
    if needle:
        lines.append("[过滤] 关键字 %r：命中 %d 个包（最多显示 30 个）" % (a.filter, len(matched)))
        for m in matched[:30]:
            lines.append("  #%-4d len=%-5d %-10s  …%s…" % (m["index"], m["len"], m["proto"], m["context"]))
        if len(matched) > 30:
            lines.append("  … 还有 %d 个命中（完整列表见 --json）" % (len(matched) - 30))
        if not matched:
            lines.append("  没命中。可换更短的关键字（如 flag / key / http），或先不加 --filter 看统计。")
    else:
        lines.append("[提示] 加 --filter <关键字> 可在原始字节里找线索（如 flag、pass、token）")
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())