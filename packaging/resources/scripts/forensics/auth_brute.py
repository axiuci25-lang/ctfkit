#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""auth_brute.py — 认证日志分析：SSH 暴力破解识别（失败 Top IP / 用户名 / 成功登录 / 可疑 IP）（CTFkit · 取证原创 · 第 20 轮）

给 auth.log / secure / sshd 日志（或任意含 sshd 行的文本）：统计每条「Failed password for [invalid user ]<user> from <ip>」，
按 IP / 用户名 排行；把「Accepted password/publickey for <user> from <ip>」列出来；失败次数 >= 阈值（默认 3）的 IP 标成
暴力破解嫌疑（并提示是否紧接着登录成功 → 可能已被攻破）。

用法示例：
    python scripts/forensics/auth_brute.py --file auth.log
    python scripts/forensics/auth_brute.py --file auth.log --threshold 5 --json
"""
import argparse
import json
import os
import re
import sys
from collections import Counter

FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})")
INVALID_RE = re.compile(r"Invalid user (\S+) from (\d{1,3}(?:\.\d{1,3}){3})")
ACCEPT_RE = re.compile(r"Accepted (password|publickey) for (\S+) from (\d{1,3}(?:\.\d{1,3}){3})")
TS_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


def analyze(text: str, threshold: int, top: int):
    fail_ips, fail_users, accepted, invalid_users = Counter(), Counter(), [], Counter()
    first_ts, last_ts = "", ""
    failed_total = 0
    for line in text.splitlines():
        ts = TS_RE.match(line)
        if ts:
            if not first_ts:
                first_ts = ts.group(1)
            last_ts = ts.group(1)
        m = FAIL_RE.search(line)
        if m:
            failed_total += 1
            fail_users[m.group(1)] += 1
            fail_ips[m.group(2)] += 1
            continue
        m = INVALID_RE.search(line)
        if m:
            invalid_users[m.group(1)] += 1
            continue
        m = ACCEPT_RE.search(line)
        if m:
            accepted.append({"method": m.group(1), "user": m.group(2), "ip": m.group(3),
                             "ts": ts.group(1) if ts else ""})
    suspects = [{"ip": ip, "failed": n, "accepted_after": any(a["ip"] == ip for a in accepted)}
                for ip, n in fail_ips.most_common() if n >= threshold]
    return {"failed_total": failed_total,
            "top_ips": [{"ip": ip, "count": n} for ip, n in fail_ips.most_common(top)],
            "top_users": [{"user": u, "count": n} for u, n in fail_users.most_common(top)],
            "invalid_users": [{"user": u, "count": n} for u, n in invalid_users.most_common(top)],
            "accepted": accepted, "suspects": suspects,
            "window": {"first": first_ts, "last": last_ts}}


def main():
    ap = argparse.ArgumentParser(description="认证日志分析：SSH 暴力破解识别（失败 Top IP/用户、成功登录、嫌疑 IP）",
                                 epilog="示例: auth_brute.py --file auth.log --threshold 3 --json")
    ap.add_argument("--file", required=True, help="auth.log / secure / 任意 sshd 日志文本")
    ap.add_argument("--threshold", type=int, default=3, help="单 IP 失败多少次算暴力破解嫌疑（默认 3）")
    ap.add_argument("--top", type=int, default=10, help="Top 列表长度（默认 10）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        with open(a.file, "rb") as f:
            text = f.read().decode("utf-8", "replace")
        r = analyze(text, max(1, a.threshold), max(1, a.top))
    except Exception as e:
        return fail("解析失败: %s" % e)
    log = ["[认证日志] 失败密码 %d 次 · 成功登录 %d 次 · 时间窗 %s ~ %s" % (
        r["failed_total"], len(r["accepted"]), r["window"]["first"] or "-", r["window"]["last"] or "-")]
    log.append("  失败 Top IP: " + (", ".join("%s×%d" % (x["ip"], x["count"]) for x in r["top_ips"]) or "-"))
    log.append("  失败 Top 用户: " + (", ".join("%s×%d" % (x["user"], x["count"]) for x in r["top_users"]) or "-"))
    for s in r["suspects"]:
        log.append("  [!] 暴力破解嫌疑 IP %s：失败 %d 次%s" % (s["ip"], s["failed"], "，且之后有成功登录（可能已攻破）" if s["accepted_after"] else ""))
    for x in r["accepted"][:20]:
        log.append("  成功登录: %s 用户=%s IP=%s %s" % (x["method"], x["user"], x["ip"], x["ts"]))
    payload = {"ok": True}
    payload.update(r)
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())