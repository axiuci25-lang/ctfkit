#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""beacon_detect.py — 周期外连 / C2 心跳（beacon）检测：按 (src→dst:dport) 算包到达间隔统计（CTFkit · 流量分析原创 · 第 17 轮）

木马/后门回连常每隔固定秒数「打卡」（beacon）。本工具读 pcap 包时间戳，按 (源IP → 目的IP:目的端口) 聚合时间序列，
计算间隔的 均值 / 标准差 / 变异系数 CV=std/mean：包数 ≥ --min-count 且 CV ≤ --cv（默认 0.30）就标为疑似周期性 beacon。

用法示例：
    python scripts/traffic/beacon_detect.py --file capture.pcap
    python scripts/traffic/beacon_detect.py --file capture.pcap --cv 0.25 --json
"""
import argparse
import json
import math
import os
import socket
import struct
import sys


def iter_ts_packets(data: bytes):
    """产出 (时间戳秒, 包字节)。"""
    if len(data) < 4:
        raise ValueError("文件太短")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        off = 0
        while off + 12 <= len(data):
            bt, bl = struct.unpack("<II", data[off:off + 8])
            if bl < 12 or off + bl > len(data):
                break
            body = data[off + 8:off + bl - 4]
            if bt == 6 and len(body) >= 20:
                _i, hi, lo, cap, _o = struct.unpack("<IIIII", body[:20])
                yield (hi << 32 | lo) / 1e6, body[20:20 + cap]
            off += bl
        return
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        en, nano = "<", magic == b"\x4d\x3c\xb2\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        en, nano = ">", magic == b"\xa1\xb2\x3c\x4d"
    else:
        raise ValueError("不是 pcap/pcapng")
    off = 24
    while off + 16 <= len(data):
        sec, sub, cap, _o = struct.unpack(en + "IIII", data[off:off + 16])
        pkt = data[off + 16:off + 16 + cap]
        if len(pkt) < cap:
            break
        yield sec + sub / (1e9 if nano else 1e6), pkt
        off += 16 + cap


def l4_of(pkt: bytes):
    """返回 (src, dst, proto, dport) 或 None（只看 IPv4 TCP/UDP）。"""
    if len(pkt) < 14:
        return None
    et = struct.unpack(">H", pkt[12:14])[0]
    o = 14
    while et in (0x8100, 0x88A8) and len(pkt) >= o + 4:
        et = struct.unpack(">H", pkt[o + 2:o + 4])[0]; o += 4
    if et != 0x0800:
        return None
    ip = pkt[o:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    proto = ip[9]
    if proto not in (6, 17):
        return None
    ihl = (ip[0] & 0x0F) * 4
    if len(ip) < ihl + 4:
        return None
    _sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
    return socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), "TCP" if proto == 6 else "UDP", dp


def stats(ts_list):
    ts_list = sorted(ts_list)
    if len(ts_list) < 2:
        return None
    gaps = [b - a for a, b in zip(ts_list, ts_list[1:]) if b - a > 0.001]
    if len(gaps) < 1:
        return None
    mean = sum(gaps) / len(gaps)
    var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
    std = math.sqrt(var)
    cv = std / mean if mean > 0 else 999
    return {"mean": round(mean, 3), "std": round(std, 3), "cv": round(cv, 3), "min": round(min(gaps), 3), "max": round(max(gaps), 3)}


def main():
    ap = argparse.ArgumentParser(description="周期外连/beacon 检测：按 (src→dst:dport) 的到达间隔均值/标准差/CV 判周期性",
                                 epilog="示例: beacon_detect.py --file capture.pcap --cv 0.3 --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--min-count", type=int, default=5, help="至少多少个包才参与判定（默认 5）")
    ap.add_argument("--cv", type=float, default=0.30, help="变异系数阈值：CV ≤ 该值算周期（默认 0.30，越小越严）")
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
        flows = {}
        for ts, pkt in iter_ts_packets(data):
            r = l4_of(pkt)
            if not r:
                continue
            key = "%s -> %s:%d [%s]" % (r[0], r[1], r[3], r[2])
            flows.setdefault(key, []).append(ts)
    except Exception as e:
        return fail("解析失败: %s" % e)
    rows, suspicious = [], []
    for key, ts_list in flows.items():
        st = stats(ts_list)
        if not st or len(ts_list) < a.min_count:
            continue
        row = {"flow": key, "packets": len(ts_list), "intervals": st, "periodic": st["cv"] <= a.cv}
        rows.append(row)
    rows.sort(key=lambda r: r["intervals"]["cv"])
    suspicious = [r for r in rows if r["periodic"]]
    log = ["[beacon 检测] 候选流 %d 条（包数≥%d）| 疑似周期外连 %d 条（CV≤%.2f）" % (len(rows), a.min_count, len(suspicious), a.cv)]
    for r in suspicious:
        iv = r["intervals"]
        log.append("  [周期?] %-44s %3d 包  间隔均值 %.2fs ± %.2fs (CV=%.2f, min=%.1f max=%.1f)" % (
            r["flow"], r["packets"], iv["mean"], iv["std"], iv["cv"], iv["min"], iv["max"]))
    others = [r for r in rows if not r["periodic"]][:5]
    for r in others:
        iv = r["intervals"]
        log.append("  [不规律] %-44s %3d 包  CV=%.2f 均值 %.2fs" % (r["flow"], r["packets"], iv["cv"], iv["mean"]))
    if not rows:
        log.append("  （没有包数足够的流；减小 --min-count 再看）")
    payload = {"ok": True, "candidates": len(rows), "suspicious_count": len(suspicious), "suspicious": suspicious[:20],
               "thresholds": {"min_count": a.min_count, "cv": a.cv}, "top_regular": rows[:20]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())