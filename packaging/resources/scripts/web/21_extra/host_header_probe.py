#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""host_header_probe.py — Host 头注入 / 反射探测（CTFkit 原创 · web 扩展 · 第 12 轮）

用原始 socket 发 HTTP 请求（能自由改 Host 头，标准库高层 API 不容易做到），做两次探测：
  1) 把 Host 换成 evil.example，看响应体里是否出现 evil.example（密码重置链接/缓存投毒类漏洞信号）
  2) Host 保持正常 + X-Forwarded-Host: evil.example，看是否被信任并回显
只支持 http 与 https（https 走默认校验不校验证书）。

用法示例：
    python scripts/web/21_extra/host_header_probe.py --url http://127.0.0.1:8899/reset
"""
import argparse
import json
import socket
import ssl
import sys
from urllib.parse import urlsplit


def raw_http(url, host_header, extra=(), timeout=5):
    u = urlsplit(url)
    host, port = u.hostname, u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    lines = ["GET %s HTTP/1.1" % path, "Host: %s" % host_header, "Connection: close", "User-Agent: CTFkit-hosthdr/1.0"]
    lines += list(extra)
    payload = ("\r\n".join(lines) + "\r\n\r\n").encode()
    s = socket.create_connection((host, port), timeout=timeout)
    if u.scheme == "https":
        ctx = ssl._create_unverified_context()
        s = ctx.wrap_socket(s, server_hostname=host)
    try:
        s.sendall(payload)
        raw = b""
        need = None   # 本机回环怪癖：收不到 FIN，不能等 recv 返回空；按 Content-Length 收齐就停
        while True:
            b = s.recv(4096)
            if not b:
                break
            raw += b
            if need is None and b"\r\n\r\n" in raw:
                head0 = raw.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace").lower()
                need = 0
                for ln in head0.split("\r\n"):
                    if ln.startswith("content-length:"):
                        try:
                            need = int(ln.split(":", 1)[1].strip())
                        except ValueError:
                            need = 0
            if need is not None:
                body_len = len(raw.split(b"\r\n\r\n", 1)[1]) if b"\r\n\r\n" in raw else 0
                if body_len >= need:
                    break
            if len(raw) > 262144:
                break
    finally:
        try:
            s.close()
        except Exception:
            pass
    head, _, body = raw.partition(b"\r\n\r\n")
    status = 0
    first = head.splitlines()[0].decode("latin1", "replace") if head else ""
    parts = first.split()
    if len(parts) >= 2 and parts[1].isdigit():
        status = int(parts[1])
    return status, body.decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser(description="Host 头注入探测：改 Host / 加 X-Forwarded-Host 看响应体是否回显外部域",
                                 epilog="示例: host_header_probe.py --url http://127.0.0.1:8899/reset")
    ap.add_argument("--url", required=True, help="目标 URL")
    ap.add_argument("--host", default="evil.example", help="伪造的域名（默认 evil.example）")
    ap.add_argument("--timeout", type=float, default=5, help="超时秒数（默认 5）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    u = urlsplit(a.url)
    netloc = u.netloc
    probes, findings = [], []
    for kind, host_val, extra in (("host", a.host, ()), ("x-forwarded-host", netloc, ("X-Forwarded-Host: " + a.host,))):
        try:
            status, body = raw_http(a.url, host_val, extra, a.timeout)
        except Exception as e:
            probes.append({"kind": kind, "error": "%s: %s" % (type(e).__name__, e)})
            continue
        reflected = a.host.lower() in body.lower()
        probes.append({"kind": kind, "status": status, "len": len(body), "reflected": reflected})
        if reflected:
            findings.append("%s 探测：响应体里回显了伪造域名 %s（疑似信任该头拼链接）" % (kind, a.host))
    out = {"ok": True, "url": a.url, "host": a.host, "probes": probes, "findings": findings}
    log = ["[Host 头探测] %s  host=%s" % (a.url, a.host)]
    for p in probes:
        if "error" in p:
            log.append("  %s → 出错: %s" % (p["kind"], p["error"]))
        else:
            log.append("  %-16s status=%d len=%d reflected=%s" % (p["kind"], p["status"], p["len"], p["reflected"]))
    log += ["  [!] " + f for f in findings] or ["  未发现 Host 头反射"]
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())