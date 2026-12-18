#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
"""
散列识别 —— 撞到一串 32 位十六进制，先搞清它是什么再想办法
------------------------------------------------------------------
不同的密码散列长得不一样，长度和字符集就是指纹。
本脚本只看形状（不联网、不撞库），告诉你这是什么、该怎么处理。
"""
import argparse, re

SIGS = [
    (r"^[a-f0-9]{32}$", "MD5 / NTLM", "32 位十六进制。可能是有盐 MD5、也可能是 NTLM（Windows）"),
    (r"^[a-f0-9]{40}$", "SHA-1", "40 位。Git 对象 ID 也是这个形状"),
    (r"^[a-f0-9]{56}$", "SHA-224", "少见"),
    (r"^[a-f0-9]{64}$", "SHA-256", "64 位"),
    (r"^[a-f0-9]{96}$", "SHA-384", ""),
    (r"^[a-f0-9]{128}$", "SHA-512", ""),
    (r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$", "bcrypt", "带成本的慢散列，爆破代价高，只能字典"),
    (r"^\$1\$[./A-Za-z0-9]{8}\$[./A-Za-z0-9]{22}$", "MD5-crypt", "Unix 老式 /etc/shadow"),
    (r"^\$5\$", "SHA-256-crypt", "Linux shadow"),
    (r"^\$6\$", "SHA-512-crypt", "Linux shadow，最常见"),
    (r"^\$argon2", "Argon2", "现代 KDF"),
    (r"^\*[A-F0-9]{40}$", "MySQL 4.1+ (PASSWORD)", "带 * 前缀，mysql.user 里的老格式"),
    (r"^[A-F0-9]{16}$", "MySQL 3.23 / DES", "16 位大写"),
    (r"^\$P\$", "phpBB / WordPress", "WordPress 的 phpass"),
    (r"^\$H\$", "phpBB3", ""),
    (r"^[a-f0-9]{32}:[a-f0-9]{32}$", "MD5(salt):MD5(pass) 或 vBulletin", "冒号分隔，多半带盐"),
    (r"^\{SSHA\}", "LDAP SSHA", "Base64 后跟盐"),
]

def main():
    ap = argparse.ArgumentParser(
        description="散列识别：看形状判断这串十六进制是什么散列，给出处理方向。",
        epilog="例：python 07_dump/hash_hint.py --hash 5f4dcc3b5aa765d61d8327deb882cf99")
    ap.add_argument("--hash", action="append", help="要识别的散列，可写多次；不给就从标准输入逐行读")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    items = a.hash or [l.strip() for l in sys.stdin if l.strip()]
    if not items:
        die("没给 --hash，标准输入也是空的")

    out = []
    for h in items:
        h = h.strip()
        hit = None
        for pat, name, note in SIGS:
            if re.match(pat, h, re.I):
                hit = (name, note)
                break
        if hit:
            out.append({"hash": h, "type": hit[0], "note": hit[1], "len": len(h)})
        else:
            out.append({"hash": h, "type": "未识别", "note": "长度 %d，字符集 %s" % (
                len(h), "十六进制" if re.match(r"^[a-f0-9]+$", h, re.I) else "非十六进制"), "len": len(h)})

    if a.json:
        json_out({"items": out})
        return

    print()
    rows = [[o["hash"][:48] + ("…" if len(o["hash"]) > 48 else ""), o["type"], o["note"]] for o in out]
    table(rows, ["散列", "类型", "说明"])
    print()
    known = [o for o in out if o["type"] != "未识别"]
    if known:
        t = {o["type"] for o in known}
        if "MD5 / NTLM" in t:
            info("MD5 先试公开彩虹表（常见弱口令秒出），不行就上 hashcat -m 0 + rockyou")
        if any("bcrypt" in x or "crypt" in x for x in t):
            info("这是慢散列，别硬爆，走字典 + 规则（hashcat -m 3200 / -m 1800）")
        if any("MySQL" in x for x in t):
            info("MySQL 散列可先试 PASSWORD() 反推，或直接看能否改成已知散列登录")

if __name__ == "__main__":
    main()
