#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""http_blob_list.py — 列出 pcap 里 HTTP 响应传输的所有对象（状态码/类型/大小/文件名，可疑可执行文件高亮）（CTFkit · 流量分析原创 · 第 20 轮）

从恶意流量包还原「下载了什么」：逐条 HTTP 响应 → Content-Type / Content-Length / Content-Disposition 的 filename，
扩展名是 exe/dll/elf/so/php/jsp/asp/bat/sh 等会标 suspicious。按流重组（同一方向字节拼接）后再找 `HTTP/1.x ` 响应头。

用法示例：
    python scripts/traffic/http_blob_list.py --file capture.pcap
    python scripts/traffic/http_blob_list.py --file capture.pcap --json
"""
import argparse
import json
import os
import re
import socket
import struct
import sys

SUSPICIOUS_EXT = (".exe", ".dll", ".elf", ".so", ".bin", ".php", ".jsp", ".asp", ".aspx", ".bat", ".cmd", ".ps1", ".sh", ".vbs", ".jar")
RESP_RE = re.compile(rb"HTTP/1\.[01] (\d{3}) [^\r\n]*\r\n")


def iter_tcp(data: bytes):
    """yield (src, dst, sport, dport, payload)"""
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
                pkts.append((lt, body[20:20 + struct.unpack("<I", body[12:16])[0]]))
            off += bl
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        en = "<" if magic[0] in (0xd4, 0x4d) else ">"
        lt = struct.unpack(en + "I", data[20:24])[0]
        off = 24
        while off + 16 <= len(data):
            _s, _u, cap, _o = struct.unpack(en + "IIII", data[off:off + 16])
            pkts.append((lt, data[off + 16:off + 16 + cap]))
            off += 16 + cap
    else:
        raise ValueError("不是 pcap/pcapng")
    for lt, pkt in pkts:
        if lt in (101, 12, 228):
            ip = pkt
        elif len(pkt) >= 14:
            et = struct.unpack(">H", pkt[12:14])[0]; o = 14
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
        thl = (ip[ihl + 12] >> 4) * 4
        if thl < 20 or len(ip) < ihl + thl:
            continue
        payload = ip[ihl + thl:]
        if payload:
            yield socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), struct.unpack(">H", ip[ihl:ihl + 2])[0], struct.unpack(">H", ip[ihl + 2:ihl + 4])[0], payload


def parse_objects(stream: bytes):
    out = []
    pos = 0
    while True:
        m = RESP_RE.search(stream, pos)
        if not m:
            break
        status = int(m.group(1))
        hend = stream.find(b"\r\n\r\n", m.end())
        if hend < 0:
            break
        head = stream[m.end():hend].decode("latin-1", "replace")
        headers = {}
        for line in head.split("\r\n"):
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
        ctype = headers.get("content-type", "")
        clen = headers.get("content-length", "")
        try:
            clen_i = int(clen) if clen else None
        except ValueError:
            clen_i = None
        disp = headers.get("content-disposition", "")
        fn = ""
        mm = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', disp)
        if mm:
            fn = mm.group(1).strip()
        body_start = hend + 4
        avail = len(stream) - body_start
        size = clen_i if clen_i is not None else avail
        low = fn.lower()
        suspicious = bool(fn) and low.endswith(SUSPICIOUS_EXT)
        if not fn and ctype:
            lowc = ctype.lower()
            if any(x in lowc for x in ("x-msdownload", "x-dosexec", "x-executable", "x-sh", "octet-stream", "x-php", "x-javascript")):
                suspicious = True
        out.append({"status": status, "ctype": ctype, "length": size, "available": avail,
                    "filename": fn, "suspicious": suspicious, "truncated": clen_i is not None and avail < clen_i})
        pos = body_start + (clen_i if clen_i is not None and clen_i > 0 else 0)
        if clen_i is not None and clen_i > 0 and avail >= clen_i:
            pos = body_start + clen_i
    return out


def main():
    ap = argparse.ArgumentParser(description="列出 pcap 里 HTTP 响应传输的对象（类型/大小/文件名，可疑可执行文件高亮）",
                                 epilog="示例: http_blob_list.py --file capture.pcap --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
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
        streams = {}
        for src, dst, sport, dport, payload in iter_tcp(data):
            streams.setdefault((src, sport, dst, dport), []).append(payload)
    except Exception as e:
        return fail("解析失败: %s" % e)

    objects = []
    for (src, sport, dst, dport), parts in streams.items():
        stream = b"".join(parts)
        if b"HTTP/1." not in stream:
            continue
        for o in parse_objects(stream):
            o["flow"] = "%s:%d -> %s:%d" % (src, sport, dst, dport)
            objects.append(o)

    sus = [o for o in objects if o["suspicious"]]
    log = ["[HTTP 对象清单] 共 %d 个响应对象，可疑 %d 个" % (len(objects), len(sus))]
    for o in objects[:60]:
        mark = "  ⚠ " if o["suspicious"] else "    "
        log.append("%s%-3d %-28s len=%-8d %s%s" % (
            mark, o["status"], (o["ctype"] or "-")[:28], o["length"], o["filename"] or "(无文件名)",
            " [未截全]" if o["truncated"] else ""))
    if not objects:
        log.append("  （没找到 HTTP 响应；明文 HTTP 才会出现，HTTPS 流量请用 tls_sni/tls_cert）")
    payload = {"ok": True, "count": len(objects), "suspicious_count": len(sus), "objects": objects, "suspicious": sus}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())