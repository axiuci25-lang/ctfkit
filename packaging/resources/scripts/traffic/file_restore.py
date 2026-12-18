#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""file_restore.py — 从 pcap 的 TCP 流里还原被传输的文件（CTFkit · 流量分析原创 · 第 15 轮）

流量题常考「把传输的文件提出来」：HTTP 下载的图片/压缩包、FTP 数据流、自定义协议传的 PDF。
做法：按五元组重组 TCP 流 → 对每条的字节流按魔数找内嵌文件（PNG/JPEG/GIF/PDF/ZIP/7z/ELF）→ 算大小 →
加 --out 目录把还原出来的文件写盘；同时给出每条流 HTTP 响应头里的 Content-Type / Content-Disposition 线索。

用法示例：
    python scripts/traffic/file_restore.py --file capture.pcap
    python scripts/traffic/file_restore.py --file capture.pcap --out restored/ --json
"""
import argparse
import json
import os
import re
import struct
import sys

SIGS = [("png", b"\x89PNG\r\n\x1a\n", "png"), ("jpg", b"\xff\xd8\xff", "jpg"), ("gif", b"GIF89a", "gif"),
        ("gif", b"GIF87a", "gif"), ("pdf", b"%PDF-", "pdf"), ("zip", b"PK\x03\x04", "zip"),
        ("7z", b"7z\xbc\xaf\x27\x1c", "7z"), ("elf", b"\x7fELF", "elf")]
CT_RE = re.compile(rb"Content-Type:\s*([^\r\n;]+)", re.I)
CD_RE = re.compile(rb"Content-Disposition:[^\r\n]*filename\*?=([^\r\n;]+)", re.I)


def iter_tcp_streams(data: bytes):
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
    import socket
    streams, order = {}, []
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
        payload = ip[ihl + thl:]
        if not payload:
            continue
        k = (src, dst, sp, dp)
        if k not in streams:
            streams[k] = bytearray(); order.append(k)
        streams[k] += payload
    return order, streams


def carve_size(s: bytes, kind: str, start: int):
    if kind == "png":
        e = s.find(b"IEND", start)
        return (e + 8 - start, True) if e >= 0 and e + 8 <= len(s) else (len(s) - start, False)
    if kind == "jpg":
        e = s.find(b"\xff\xd9", start + 3)
        return (e + 2 - start, True) if e >= 0 else (len(s) - start, False)
    if kind == "gif":
        e = s.find(b"\x3b", start + 6)
        return (e + 1 - start, True) if e >= 0 else (len(s) - start, False)
    if kind == "pdf":
        e = s.find(b"%%EOF", start)
        return (e + 5 - start, True) if e >= 0 else (len(s) - start, False)
    if kind == "zip":
        pos = start
        while True:
            pos = s.find(b"PK\x05\x06", pos)
            if pos < 0:
                return len(s) - start, False
            if pos + 22 <= len(s):
                clen = struct.unpack("<H", s[pos + 20:pos + 22])[0]
                if pos + 22 + clen <= len(s):
                    return pos + 22 + clen - start, True
            pos += 4
    return len(s) - start, False


def main():
    ap = argparse.ArgumentParser(description="从 pcap 的 TCP 流里按魔数还原传输的文件（PNG/JPG/GIF/PDF/ZIP/7z/ELF）",
                                 epilog="示例: file_restore.py --file capture.pcap --out restored --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--out", default="", help="可选：还原出的文件写到这个目录（默认只报告不写盘）")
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
        order, streams = iter_tcp_streams(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    found, extracted, hints = [], 0, []
    for k in order:
        s = bytes(streams[k])
        flow = "%s:%d -> %s:%d" % (k[0], k[2], k[1], k[3])
        m = CT_RE.search(s)
        cd = CD_RE.search(s)
        if m or cd:
            hints.append({"flow": flow, "content_type": m.group(1).decode("latin-1", "replace") if m else "",
                          "filename": cd.group(1).decode("latin-1", "replace").strip('" ') if cd else ""})
        cands = []
        for name, sig, ext in SIGS:
            i = 0
            while True:
                i = s.find(sig, i)
                if i < 0:
                    break
                sz, comp = carve_size(s, name, i)
                cands.append({"type": name, "ext": ext, "stream": flow, "offset": i, "size": sz, "complete": comp})
                i += 1
        cands.sort(key=lambda x: (x["offset"], -x["size"]))
        last_end = -1
        for c in cands:
            if c["offset"] < last_end:
                continue
            if a.out:
                os.makedirs(a.out, exist_ok=True)
                fn = "%02d_%s.%s" % (len(found), c["type"], c["ext"])
                with open(os.path.join(a.out, fn), "wb") as f:
                    f.write(s[c["offset"]:c["offset"] + c["size"]])
                c["saved_as"] = fn
                extracted += 1
            found.append(c)
            last_end = c["offset"] + c["size"]
    log = ["[文件还原] TCP 流 %d 条 | 命中内嵌文件 %d 个%s" % (len(order), len(found), (" | 已写盘 %d 个 → %s" % (extracted, a.out)) if a.out else "")]
    for c in found[:30]:
        log.append("  %-4s %7d 字节 %s @%d 流=%s%s" % (c["type"], c["size"], "完整" if c["complete"] else "近似", c["offset"], c["stream"], (" → " + c.get("saved_as", "")) if c.get("saved_as") else ""))
    for h in hints[:10]:
        log.append("  [HTTP 线索] %s  type=%s filename=%s" % (h["flow"], h["content_type"] or "-", h["filename"] or "-"))
    if not found:
        log.append("  （没有按魔数找到内嵌文件；可先用 traffic_http_extract 看请求/响应）")
    payload = {"ok": True, "streams": len(order), "count": len(found), "found": found[:60], "extracted": extracted,
               "out_dir": a.out or "", "http_hints": hints[:10]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())