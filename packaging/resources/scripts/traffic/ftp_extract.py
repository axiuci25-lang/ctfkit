#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ftp_extract.py — 从 pcap 里提取 FTP 命令、账号密码与传输文件名（CTFkit · 流量分析原创 · 第 16 轮）

FTP 明文传输：控制通道（21 端口）ASCII 命令 USER/PASS/RETR/STOR/CWD/PWD/TYPE/PASV/EPSV/PORT/LIST/QUIT。
本工具按 TCP 流重组后逐行解析命令与响应，配出 USER+PASS 凭据对，列出 RETR/STOR 的文件名；
传输的数据文件本身可再用 traffic_file_restore 从数据流里还原。

用法示例：
    python scripts/traffic/ftp_extract.py --file capture.pcap
    python scripts/traffic/ftp_extract.py --file capture.pcap --json
"""
import argparse
import json
import os
import re
import struct
import sys

FTP_CMDS = {"USER", "PASS", "ACCT", "CWD", "XCWD", "CDUP", "SMNT", "QUIT", "REIN", "PORT", "PASV", "TYPE", "STRU",
            "MODE", "RETR", "STOR", "STOU", "APPE", "ALLO", "REST", "RNFR", "RNTO", "ABOR", "DELE", "RMD", "MKD",
            "PWD", "LIST", "NLST", "SITE", "SYST", "STAT", "HELP", "NOOP", "EPSV", "SIZE", "MDTM"}
CMD_RE = re.compile(r"^([A-Z]{3,5})(?:[ \t]+(.*))?$")


def iter_tcp_payload(data: bytes):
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
        if payload:
            yield src, dst, sp, dp, payload


def main():
    ap = argparse.ArgumentParser(description="从 pcap 提取 FTP 命令 / USER+PASS 凭据 / RETR·STOR 文件名",
                                 epilog="示例: ftp_extract.py --file capture.pcap --json")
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
        rows = list(iter_tcp_payload(data))
    except Exception as e:
        return fail("解析失败: %s" % e)
    streams, order = {}, []
    for src, dst, sp, dp, payload in rows:
        k = (src, dst, sp, dp)
        if k not in streams:
            streams[k] = bytearray(); order.append(k)
        streams[k] += payload
    commands, files, creds, responses = [], [], [], []
    for k in order:
        s = bytes(streams[k])
        for line in s.decode("latin-1", "replace").split("\r\n"):
            line = line.strip("\r\n")
            if not line:
                continue
            if line[:3].isdigit() and (len(line) == 3 or line[3] in " -"):
                responses.append(line[:120])
                continue
            m = CMD_RE.match(line)
            if m and m.group(1) in FTP_CMDS:
                cmd, arg = m.group(1), (m.group(2) or "").strip()
                commands.append({"cmd": cmd, "arg": arg, "flow": "%s:%d -> %s:%d" % (k[0], k[2], k[1], k[3])})
                if cmd in ("RETR", "STOR", "APPE", "STOU") and arg:
                    files.append({"op": cmd, "name": arg})
    # USER 后跟 PASS 配对
    pending_user = None
    for c in commands:
        if c["cmd"] == "USER":
            pending_user = c["arg"]
        elif c["cmd"] == "PASS" and pending_user is not None:
            creds.append({"user": pending_user, "pass": c["arg"]})
            pending_user = None
    if not commands and not responses:
        log = ["[FTP 提取] %s：流 %d 条，没发现 FTP 明文命令/响应（可能不是 FTP 或已加密）" % (os.path.basename(a.file), len(order))]
    else:
        log = ["[FTP 提取] 流 %d 条 | 命令 %d 条 | 响应 %d 条 | 凭据 %d 组 | 传输文件命令 %d 个" % (len(order), len(commands), len(responses), len(creds), len(files))]
        for c in creds:
            log.append("  [凭据] %s / %s" % (c["user"], c["pass"]))
        for f in files:
            log.append("  [文件] %s %s" % (f["op"], f["name"]))
        for c in commands[:30]:
            log.append("  > %s %s" % (c["cmd"], c["arg"]))
        for r in responses[:12]:
            log.append("  < %s" % r)
    payload = {"ok": True, "streams": len(order), "commands": commands[:80], "responses": responses[:40],
               "credentials": creds, "files": files}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())