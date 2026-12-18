#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tcp_streams.py — 列出 pcap 里所有 TCP 流并可按编号查看/导出某条流（CTFkit · 流量分析原创 · 第 16 轮）

把每条 (src,dst,sport,dport) 方向的 TCP 载荷拼成流：给编号、包数、字节数、可打印预览；
--index N 输出第 N 条流的完整 ASCII 视图（不可打印字节显示为 .），--out 文件 把第 N 条流原始字节写盘。

用法示例：
    python scripts/traffic/tcp_streams.py --file capture.pcap
    python scripts/traffic/tcp_streams.py --file capture.pcap --index 2 --json
"""
import argparse
import json
import os
import struct
import sys


def load(data: bytes):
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
    return pkts


def tcp_rows(pkts):
    import socket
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
        thl = (ip[ihl + 12] >> 4) * 4
        if thl < 20 or len(ip) < ihl + thl:
            continue
        yield src, dst, sp, dp, ip[ihl + thl:]


def ascii_view(b: bytes, limit=4000) -> str:
    return "".join(chr(c) if 32 <= c < 127 or c in (9, 10, 13) else "." for c in b[:limit])


def main():
    ap = argparse.ArgumentParser(description="列出 pcap 里所有 TCP 流（编号/包数/字节/预览），可 --index 看某条流",
                                 epilog="示例: tcp_streams.py --file capture.pcap --index 1 --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--index", type=int, default=-1, help="查看并输出第 N 条流（从 0 开始；默认不展开）")
    ap.add_argument("--out", default="", help="配合 --index：把该流原始字节写到文件")
    ap.add_argument("--max", type=int, default=30, help="最多列出多少条流（默认 30）")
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
        pkts = load(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    streams, order, counts = {}, [], {}
    for src, dst, sp, dp, payload in tcp_rows(pkts):
        k = (src, dst, sp, dp)
        counts[k] = counts.get(k, 0) + 1
        if not payload:
            continue
        if k not in streams:
            streams[k] = bytearray(); order.append(k)
        streams[k] += payload
    rows = []
    for i, k in enumerate(order):
        b = bytes(streams[k])
        rows.append({"index": i, "flow": "%s:%d -> %s:%d" % (k[0], k[2], k[1], k[3]), "packets": counts[k],
                     "bytes": len(b), "preview": ascii_view(b, 120).replace("\r", " ").replace("\n", " ")})
    log = ["[TCP 流] %s | 有载荷的流 %d 条" % (os.path.basename(a.file), len(rows))]
    for r in rows[:a.max]:
        log.append("  #%-2d %-46s %4d 包 / %6d 字节  %s" % (r["index"], r["flow"], r["packets"], r["bytes"], r["preview"][:70]))
    dumped = None
    if 0 <= a.index < len(order):
        b = bytes(streams[order[a.index]])
        dumped = {"index": a.index, "flow": rows[a.index]["flow"], "bytes": len(b), "view": ascii_view(b, 3000)}
        log.append("--- 流 #%d 内容（前 3000 字符）---" % a.index)
        log.append(dumped["view"][:1500])
        if a.out:
            with open(a.out, "wb") as f:
                f.write(b)
            dumped["out"] = a.out
            log.append("已写盘 → %s（%d 字节）" % (a.out, len(b)))
    elif a.index >= 0:
        log.append("  [!] --index %d 超出范围（0..%d）" % (a.index, len(order) - 1))
    payload = {"ok": True, "stream_count": len(rows), "streams": rows[:a.max], "dumped": dumped}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())