#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""port_probe.py — 本机/目标 TCP 端口探测（CTFkit · automation · 运维/自愈 · v1.10.0）

对给定 host 的一组端口做 TCP connect 探测（默认 127.0.0.1），支持 22,80,8000-8005 这种写法；
并发探测，返回 open 端口列表、每个端口的状态与错误码。只做 TCP 连接尝试，不发业务数据。
仅用于本机服务排障、CTF 靶场与授权测试，请勿扫描未授权目标。

用法：
    python scripts/automation/port_probe.py --ports 8899,22,80
    python scripts/automation/port_probe.py --host 127.0.0.1 --ports 8890-8900 --timeout 0.2 --json
"""
import argparse
import concurrent.futures
import json
import socket
import sys

import _ops_common as C

MAX_PORTS = 2048


def parse_ports(spec):
    out, seen = [], set()
    for part in spec.replace("，", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if not a.strip().isdigit() or not b.strip().isdigit():
                raise ValueError("端口范围不合法: %s" % part)
            lo, hi = int(a), int(b)
            if lo > hi:
                raise ValueError("端口范围起止反了: %s" % part)
            if lo < 1 or hi > 65535:
                raise ValueError("端口需在 1-65535: %s" % part)
            rng = range(lo, hi + 1)
        else:
            if not part.isdigit():
                raise ValueError("端口不合法: %s" % part)
            p = int(part)
            if p < 1 or p > 65535:
                raise ValueError("端口需在 1-65535: %s" % part)
            rng = [p]
        for p in rng:
            if p not in seen:
                seen.add(p)
                out.append(p)
    return out


def probe_one(host, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        rc = s.connect_ex((host, port))
        return {"port": port, "open": rc == 0, "error": "" if rc == 0 else ("errno_%d" % rc)}
    except OSError as e:
        return {"port": port, "open": False, "error": type(e).__name__}
    finally:
        try:
            s.close()
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser(description="TCP 端口探测：支持 22,80,8000-8005，默认 127.0.0.1；仅限授权目标")
    ap.add_argument("--host", default="127.0.0.1", help="目标主机（默认 127.0.0.1）")
    ap.add_argument("--ports", required=True, help="端口列表：22,80,8000-8005（最多 %d 个）" % MAX_PORTS)
    ap.add_argument("--timeout", type=float, default=0.3, help="单端口连接超时秒数（默认 0.3）")
    ap.add_argument("--workers", type=int, default=32, help="并发数（默认 32）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def err(msg):
        obj = {"ok": False, "error": msg}
        print(json.dumps(obj, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    try:
        ports = parse_ports(a.ports)
    except ValueError as e:
        return err(str(e))
    if not ports:
        return err("没有有效端口")
    if len(ports) > MAX_PORTS:
        return err("端口数量 %d 超过上限 %d" % (len(ports), MAX_PORTS))
    if a.timeout <= 0:
        return err("--timeout 必须大于 0")
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(128, a.workers))) as ex:
        rows = list(ex.map(lambda p: probe_one(a.host, p, a.timeout), ports))
    rows.sort(key=lambda r: r["port"])
    opened = [r["port"] for r in rows if r["open"]]
    result = {"ok": True, "host": a.host, "checked": len(rows), "timeout": a.timeout,
              "open_count": len(opened), "open": opened, "ports": rows}
    if a.json:
        C.json_print(result)
    else:
        print("[端口探测] %s · 探测 %d 个端口 · 开放 %d 个" % (a.host, len(rows), len(opened)))
        for r in rows:
            if r["open"]:
                print("  OPEN   %5d" % r["port"])
        if not opened:
            print("  没有发现开放端口（目标未启动 / 端口不对 / 防火墙拦截）")
    return 0


if __name__ == "__main__":
    sys.exit(main())