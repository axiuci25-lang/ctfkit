#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""service_map.py — 端口 → 服务名地图与异常端口提示（CTFkit · 流量分析原创 · 第 17 轮）

把 pcap 里出现的 TCP/UDP 端口按常见端口表翻译成服务名（22 ssh / 80 http / 3306 mysql / 6379 redis / 3389 rdp…），
统计每个端口的包数与字节数；常见反弹 shell / 木马端口（4444、1337、31337、6667、5555、9001…）与完全未知的端口单独标注。

用法示例：
    python scripts/traffic/service_map.py --file capture.pcap
    python scripts/traffic/service_map.py --file capture.pcap --json
"""
import argparse
import json
import os
import socket
import struct
import sys

PORTS = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 69: "tftp",
         80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns", 139: "netbios-ssn",
         143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "syslog", 587: "smtp-sub",
         636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle",
         1723: "pptp", 2049: "nfs", 2181: "zookeeper", 2222: "ssh-alt", 2375: "docker", 2376: "docker-tls",
         3000: "dev-http", 3306: "mysql", 3389: "rdp", 5000: "upnp/dev", 5432: "postgres", 5601: "kibana",
         5672: "amqp", 5900: "vnc", 6379: "redis", 7001: "weblogic", 8000: "http-alt", 8080: "http-proxy", 8081: "http-alt",
         8443: "https-alt", 8888: "http-alt/jupyter", 9000: "php-fpm/sonar", 9090: "prometheus", 9200: "elasticsearch",
         9300: "es-transport", 11211: "memcached", 27017: "mongodb", 50000: "db2/sap"}
SUSPICIOUS = {4444: "常见反弹 shell (nc -e / Metasploit)", 4445: "常见反弹 shell", 1337: "leet/后门常用", 31337: "elite/后门常用",
              6667: "IRC（常被 C2 用）", 6666: "IRC/后门", 5555: "Android adb/反弹", 9001: "tor/supervisor", 1234: "后门常用",
              4321: "后门常用", 888: "后门常用", 9999: "后门/管理面板", 7777: "后门常用", 10000: "webmin/后门", 12345: "后门常用"}


def iter_pkts(data: bytes):
    if len(data) < 4:
        raise ValueError("文件太短")
    magic = data[:4]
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
                yield body[20:20 + struct.unpack("<I", body[12:16])[0]], lt
            off += bl
        return
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        en = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        en = ">"
    else:
        raise ValueError("不是 pcap/pcapng")
    lt = struct.unpack(en + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        _s, _u, cap, _o = struct.unpack(en + "IIII", data[off:off + 16])
        pkt = data[off + 16:off + 16 + cap]
        if len(pkt) < cap:
            break
        yield pkt, lt
        off += 16 + cap


def main():
    ap = argparse.ArgumentParser(description="pcap 端口 → 服务名地图 + 包数/字节统计 + 异常/反弹 shell 端口提示",
                                 epilog="示例: service_map.py --file capture.pcap --json")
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
        agg, unknown = {}, {}
        for pkt, lt in iter_pkts(data):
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
            if len(ip) < 28 or ip[0] >> 4 != 4:
                continue
            ihl = (ip[0] & 0x0F) * 4
            proto = ip[9]
            if proto not in (6, 17) or len(ip) < ihl + 4:
                continue
            sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
            pname = "TCP" if proto == 6 else "UDP"
            plen = len(ip)
            for port in (dp, sp):
                if port == 0:
                    continue
                k = (pname, port)
                v = agg.setdefault(k, [0, 0])
                v[0] += 1
                v[1] += plen
                if port not in PORTS:
                    unknown[port] = unknown.get(port, 0) + 1
    except Exception as e:
        return fail("解析失败: %s" % e)
    services = []
    for (pname, port), (cnt, nbytes) in agg.items():
        svc = {"proto": pname, "port": port, "name": PORTS.get(port, "unknown"), "packets": cnt, "bytes": nbytes,
               "suspicious": SUSPICIOUS.get(port, "")}
        services.append(svc)
    services.sort(key=lambda s: -s["packets"])
    sus = [s for s in services if s["suspicious"]]
    unk = sorted({s["port"] for s in services if s["name"] == "unknown"})
    log = ["[端口服务地图] 端口 %d 个 | 可疑端口 %d 个 | 未知端口 %d 个" % (len(services), len(sus), len(unk))]
    for s in services[:30]:
        log.append("  %-3s %-5d %-18s %5d 包 / %8d 字节 %s" % (s["proto"], s["port"], s["name"], s["packets"], s["bytes"], ("[!] " + s["suspicious"]) if s["suspicious"] else ""))
    if unk:
        log.append("  未知端口: %s（CTF 里少见端口可能是后门/自定义服务，用 traffic_tcp_streams 看内容）" % ", ".join(str(p) for p in unk[:20]))
    payload = {"ok": True, "port_count": len(services), "services": services[:60], "suspicious": sus[:20], "unknown_ports": unk[:40]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())