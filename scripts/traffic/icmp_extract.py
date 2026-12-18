#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""icmp_extract.py — 提取 pcap 里 ICMP 的隐藏载荷（ping 隧道 / 隐蔽信道）（CTFkit · 流量分析原创 · 第 15 轮）

ICMP 隧道题常见：ping 的 data 字段里塞了文本/flag/文件分片（或 base64）。本工具按 (src→dst) 聚合 Echo Request/Reply
的 payload（跳过 8 字节 ICMP 头），统计包数/字节/长度分布，输出可打印 ASCII 预览并抓 flag{…} 形态与超长载荷包。

用法示例：
    python scripts/traffic/icmp_extract.py --file capture.pcap
    python scripts/traffic/icmp_extract.py --file capture.pcap --min-payload 8 --json
"""
import argparse
import json
import os
import re
import socket
import struct
import sys

FLAG_RE = re.compile(rb"(?:flag|ctf|nctf|nssctf|iscc)\{[^}\r\n]{1,200}\}", re.I)
ICMP_TYPES = {0: "echo-reply", 8: "echo-request", 3: "dest-unreach", 11: "time-exceeded", 5: "redirect"}


def iter_icmp(data: bytes):
    """产出 (src, dst, icmp_type, payload)。"""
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
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 1:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        ip = ip[:total] if 20 <= total <= len(ip) else ip
        if len(ip) < ihl + 8:
            continue
        src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        itype = ip[ihl]
        yield src, dst, itype, ip[ihl + 8:]


def printable(b: bytes, limit=120):
    s = "".join(chr(c) if 32 <= c < 127 else "." for c in b[:limit])
    return s


def main():
    ap = argparse.ArgumentParser(description="提取 pcap 里 ICMP Echo 的 payload（ping 隧道/隐藏数据）",
                                 epilog="示例: icmp_extract.py --file capture.pcap --min-payload 8 --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--min-payload", type=int, default=1, help="只看 payload 长度 >= 该值的包（默认 1；看隧道可设 8+）")
    ap.add_argument("--max", type=int, default=10, help="最多列几组流（默认 10）")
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
        rows = list(iter_icmp(data))
    except Exception as e:
        return fail("解析失败: %s" % e)
    flows, big, flags = {}, [], set()
    total = 0
    for src, dst, itype, payload in rows:
        if len(payload) < a.min_payload:
            continue
        total += 1
        key = "%s -> %s [%s]" % (src, dst, ICMP_TYPES.get(itype, str(itype)))
        fl = flows.setdefault(key, {"count": 0, "bytes": 0, "buf": bytearray(), "lens": []})
        fl["count"] += 1
        fl["bytes"] += len(payload)
        fl["lens"].append(len(payload))
        fl["buf"] += payload
        for m in FLAG_RE.finditer(payload):
            flags.add(m.group(0).decode("utf-8", "replace"))
        if len(b"".join([payload]).strip()) >= 16 and any(32 <= c < 127 for c in payload[:32]):
            if len(big) < 20:
                big.append({"flow": key, "len": len(payload), "preview": printable(payload, 100)})
    flow_list = []
    for key, fl in sorted(flows.items(), key=lambda kv: -kv[1]["bytes"])[:a.max]:
        fbuf = bytes(fl["buf"])
        for m in FLAG_RE.finditer(fbuf):
            flags.add(m.group(0).decode("utf-8", "replace"))
        flow_list.append({"flow": key, "packets": fl["count"], "bytes": fl["bytes"],
                          "lens": sorted(set(fl["lens"]))[:6], "preview": printable(fbuf, 160)})
    log = ["[ICMP 载荷] ICMP 包 %d 个 | 符合 min-payload=%d 的 %d 个 | 流 %d 组 | flag 形态 %d 个" % (len(rows), a.min_payload, total, len(flows), len(flags))]
    for fl in flow_list:
        log.append("  %-52s %d 包 / %d 字节 len=%s" % (fl["flow"], fl["packets"], fl["bytes"], fl["lens"]))
        log.append("        %s" % fl["preview"])
    for b in big[:a.max]:
        log.append("  [长载荷] len=%d %s | %s" % (b["len"], b["flow"], b["preview"][:80]))
    for fl in sorted(flags)[:a.max]:
        log.append("  [flag] %s" % fl)
    payload = {"ok": True, "icmp_packets": len(rows), "matched_packets": total, "flows": flow_list,
               "long_payloads": big[:a.max], "flag_like": sorted(flags)[:a.max]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())