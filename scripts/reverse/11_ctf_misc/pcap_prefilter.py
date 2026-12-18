#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pcap_prefilter.py —— 零依赖的 pcap 预筛器。

不装 scapy / Wireshark，也能先把流量包里的"人话"捞出来：
  1) 列出所有 HTTP 请求行（GET/POST/PUT…）与 Host；
  2) 打印 POST body、URL 查询参数（明文表单最常见）；
  3) 关键字扫描（flag / password / token / secret …）；
  4) 可选把 body 导出成文件，交给别的脚本继续分析。

只支持经典 pcap（magic d4c3b2a1 / a1b2c3d4），linktype 1(Ethernet) 或 113(RAW)。
pcapng 请先 tshark -F pcap 转一下。

示例：
  python pcap_prefilter.py cap.pcap
  python pcap_prefilter.py cap.pcap --grep flag --dump-body
"""
import re
import struct
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


KEYWORDS = ["flag", "password", "passwd", "token", "secret", "admin"]


def read_pcap(path):
    data = open(path, "rb").read()
    if len(data) < 24:
        raise SystemExit("[!] 文件太小，不是 pcap")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise SystemExit("[!] 不是经典 pcap（可能是 pcapng，先 tshark -F pcap 转）")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    pkts = []
    p = 24
    n = len(data)
    while p + 16 <= n:
        _ts, _tu, incl, _orig = struct.unpack(endian + "IIII", data[p:p + 16])
        p += 16
        pkts.append(data[p:p + incl])
        p += incl
    return linktype, pkts


def l3_of(linktype, pkt):
    if linktype == 1:
        if len(pkt) < 14:
            return None
        et = struct.unpack(">H", pkt[12:14])[0]
        off = 18 if et == 0x8100 else 14
        return pkt[off:]
    return pkt


def tcp_of(l3):
    """返回 (src, sport, dst, dport, payload) 或 None。"""
    if not l3 or len(l3) < 20 or (l3[0] >> 4) != 4:
        return None
    if l3[9] != 6:
        return None
    ihl = (l3[0] & 0x0F) * 4
    src = ".".join(str(b) for b in l3[12:16])
    dst = ".".join(str(b) for b in l3[16:20])
    tcp = l3[ihl:]
    if len(tcp) < 20:
        return None
    sport, dport = struct.unpack(">HH", tcp[0:4])
    doff = (tcp[12] >> 4) * 4
    return src, sport, dst, dport, tcp[doff:]


def main():
    if len(sys.argv) < 2:
        print("用法: python pcap_prefilter.py <cap.pcap> [--grep 词] [--dump-body]")
        return
    path = sys.argv[1]
    linktype, pkts = read_pcap(path)
    print("[*] %s  linktype=%d  包数 %d" % (path, linktype, len(pkts)))

    streams = {}
    for pkt in pkts:
        r = tcp_of(l3_of(linktype, pkt))
        if not r:
            continue
        src, sp, dst, dp, payload = r
        if payload:
            streams.setdefault((src, sp, dst, dp), bytearray()).extend(payload)
    print("[*] TCP 流 %d 条" % len(streams))

    reqs = 0
    bodies = []
    for key, buf in streams.items():
        blob = bytes(buf)
        for m in re.finditer(rb"(GET|POST|PUT|HEAD|DELETE) ([^ \r\n]+) HTTP/1\.[01]", blob):
            reqs += 1
            seg = blob[m.start():m.start() + 6000]
            hm = re.search(rb"\r\nHost: ([^\r\n]+)", seg)
            host = hm.group(1).decode("latin-1") if hm else "?"
            print("\n[HTTP] %s:%d -> %s:%d" % (key[0], key[1], key[2], key[3]))
            print("    %s   Host=%s" % (m.group(0).decode("latin-1"), host))
            cm = re.search(rb"\r\n\r\n(.{1,800})", seg, re.S)
            if cm and cm.group(1).strip():
                body = cm.group(1)
                bodies.append(body)
                print("    body: %r" % body[:220])
    print("\n[*] HTTP 请求 %d 条，带 body %d 条" % (reqs, len(bodies)))

    keys = [sys.argv[sys.argv.index("--grep") + 1].lower()] if "--grep" in sys.argv else KEYWORDS
    print("[*] 关键字扫描: %s" % ", ".join(keys))
    hit = 0
    for key, buf in streams.items():
        blob = bytes(buf)
        low = blob.lower()
        for k in keys:
            i = low.find(k.encode())
            if i >= 0:
                hit += 1
                lo = max(0, i - 60)
                frag = blob[lo:i + 140].decode("latin-1").replace("\r\n", " ")
                print("    [%s:%d] %s" % (key[0], key[1], frag[:200]))
                break
    print("    命中流 %d 条" % hit)

    if "--dump-body" in sys.argv and bodies:
        out = path + ".bodies.bin"
        open(out, "wb").write(b"\n----\n".join(bodies))
        print("\n[+] body 已导出 %s" % out)


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
