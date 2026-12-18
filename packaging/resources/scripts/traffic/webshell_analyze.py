#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""webshell_analyze.py — 从 pcap 的 HTTP 请求里揪出疑似 webshell / 命令注入流量（CTFkit · 流量分析原创 · 第 15 轮）

做法：重组 TCP 流 → 拆 HTTP 请求 → 把 query string 与 body（application/x-www-form-urlencoded）拆成参数，
对每个参数值按 webshell 特征规则打分（eval/assert/system/exec/base64_decode/gzinflate/`$_POST`/反引号/chr()/常见命令…），
命中任意规则（--min-score 可调）的请求列为可疑并按分数排序。

用法示例：
    python scripts/traffic/webshell_analyze.py --file capture.pcap
    python scripts/traffic/webshell_analyze.py --file capture.pcap --min-score 2 --json
"""
import argparse
import json
import os
import re
import struct
import sys
import urllib.parse

REQUEST_RE = re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP/1\.[01]\r?\n")
RULES = [
    ("php_eval", re.compile(r"\b(eval|assert)\s*\(", re.I)),
    ("php_exec", re.compile(r"\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(", re.I)),
    ("php_superglobal", re.compile(r"\$_(POST|GET|REQUEST|COOKIE|SERVER)\s*\[", re.I)),
    ("php_decode", re.compile(r"\b(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin)\s*\(", re.I)),
    ("php_chr", re.compile(r"\bchr\s*\(\s*\d+", re.I)),
    ("php_varfunc", re.compile(r"\$[a-z_]\w*\s*\([^)]*\)", re.I)),
    ("backtick", re.compile(r"`[^`\r\n]{1,80}`")),
    ("php_upload", re.compile(r"(move_uploaded_file|file_put_contents|fwrite\s*\(\s*fopen)", re.I)),
    ("shell_cmd", re.compile(r"(\bwhoami\b|uname\s+-a|cat\s+/etc/passwd|/bin/(sh|bash)|nc\s+-e|bash\s+-i)", re.I)),
    ("traversal", re.compile(r"\.\./\.\./|/etc/passwd", re.I)),
]


def iter_packets(data: bytes):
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


def tcp_payload(pkt: bytes, lt: int):
    if lt in (101, 12, 228):
        ip = pkt
    elif len(pkt) >= 14:
        et = struct.unpack(">H", pkt[12:14])[0]
        o = 14
        while et in (0x8100, 0x88A8) and len(pkt) >= o + 4:
            et = struct.unpack(">H", pkt[o + 2:o + 4])[0]; o += 4
        if et != 0x0800:
            return None
        ip = pkt[o:]
    else:
        return None
    if len(ip) < 40 or ip[0] >> 4 != 4 or ip[9] != 6:
        return None
    ihl = (ip[0] & 0x0F) * 4
    total = struct.unpack(">H", ip[2:4])[0]
    ip = ip[:total] if 20 <= total <= len(ip) else ip
    if len(ip) < ihl + 20:
        return None
    import socket
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
    thl = (ip[ihl + 12] >> 4) * 4
    if thl < 20 or len(ip) < ihl + thl:
        return None
    return src, dst, sp, dp, ip[ihl + thl:]


def score_params(params: dict):
    rules_hit, score = [], 0
    for k, v in params.items():
        val = v or ""
        for name, rx in RULES:
            if rx.search(val):
                if name not in rules_hit:
                    rules_hit.append(name)
                    score += 1
    return score, rules_hit


def main():
    ap = argparse.ArgumentParser(description="从 pcap 的 HTTP 请求里按 webshell 特征规则打分找可疑请求",
                                 epilog="示例: webshell_analyze.py --file capture.pcap --min-score 1 --json")
    ap.add_argument("--file", required=True, help="pcap / pcapng 文件")
    ap.add_argument("--min-score", type=int, default=1, help="至少命中几条规则才列为可疑（默认 1）")
    ap.add_argument("--max", type=int, default=20, help="最多列多少条可疑请求")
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
        streams, order = {}, []
        for pkt, lt in iter_packets(data):
            r = tcp_payload(pkt, lt)
            if not r or not r[4]:
                continue
            k = (r[0], r[1], r[2], r[3])
            if k not in streams:
                streams[k] = bytearray(); order.append(k)
            streams[k] += r[4]
    except Exception as e:
        return fail("解析失败: %s" % e)
    req_total, suspicious = 0, []
    for k in order:
        s = bytes(streams[k])
        flow = "%s:%d -> %s:%d" % (k[0], k[2], k[1], k[3])
        for m in REQUEST_RE.finditer(s):
            req_total += 1
            method, target = m.group(1).decode(), m.group(2).decode("latin-1")
            hdr_end = s.find(b"\r\n\r\n", m.end())
            if hdr_end < 0:
                hdr_end = len(s)
            nxt = REQUEST_RE.search(s, hdr_end + 4)
            end = nxt.start() if nxt else len(s)
            body = s[hdr_end + 4:end]
            parsed = urllib.parse.urlsplit(target)
            params = {}
            for part in parsed.query.split("&"):
                if "=" in part or part:
                    kk, _, vv = part.partition("=")
                    params[urllib.parse.unquote_plus(kk)] = urllib.parse.unquote_plus(vv)
            ct = b"content-type:"
            hdrs = s[m.end():hdr_end].decode("latin-1", "replace")
            if "application/x-www-form-urlencoded" in hdrs.lower() or b"=" in body[:4096]:
                for part in body[:8192].decode("latin-1", "replace").split("&"):
                    if not part:
                        continue
                    kk, _, vv = part.partition("=")
                    params[urllib.parse.unquote_plus(kk)] = urllib.parse.unquote_plus(vv)
            score, hits = score_params(params)
            if score >= a.min_score and a.min_score > 0 and hits:
                suspicious.append({"flow": flow, "method": method, "path": parsed.path or target, "score": score,
                                   "rules": hits, "param_names": list(params.keys())[:10],
                                   "param_preview": " & ".join("%s=%s" % (k2, str(v2)[:60]) for k2, v2 in list(params.items())[:5])[:300]})
    suspicious.sort(key=lambda x: -x["score"])
    log = ["[webshell 分析] 流 %d 条 | HTTP 请求 %d 个 | 可疑 %d 个（min-score=%d）" % (len(order), req_total, len(suspicious), a.min_score)]
    for x in suspicious[:a.max]:
        log.append("  [%d 分] %s %s %s (%s)" % (x["score"], x["method"], x["path"], x["flow"], ",".join(x["rules"])))
        log.append("        %s" % x["param_preview"])
    if not suspicious:
        log.append("  （没有请求命中 webshell 特征规则；可加 --min-score 0 看全部请求数）")
    payload = {"ok": True, "streams": len(order), "request_count": req_total, "suspicious_count": len(suspicious),
               "suspicious": suspicious[:a.max], "min_score": a.min_score}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())