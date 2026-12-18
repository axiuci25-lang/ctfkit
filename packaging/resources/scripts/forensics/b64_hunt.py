#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b64_hunt.py — 在文本/文件里找可疑的 Base64 / Hex 长串并尝试解码（CTFkit · 取证 forensics 原创 · 第 17 轮）

很多取证/杂项题把线索编成 base64 或 hex 混在日志/备注/聊天记录里：
本工具用正则找长度 ≥ --min-len 的 base64 风格串（[A-Za-z0-9+/=_-]）和 hex 串（[0-9a-fA-F]），尝试解码，
解码结果可打印（或含 flag 形态）就报出来：kind / 原文片段 / 解码后预览 / 是否含 flag。

用法示例：
    python scripts/forensics/b64_hunt.py --file notes.txt
    python scripts/forensics/b64_hunt.py --file chat.log --min-len 12 --json
"""
import argparse
import base64
import binascii
import json
import os
import re
import sys

FLAG_RE = re.compile(r"(?:flag|ctf|nctf|nssctf|iscc)\{[^}\r\n]{1,200}\}", re.I)
B64_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{16,}(?![0-9a-fA-F])")


def make_patterns(min_len: int):
    """第 17 轮修：原来正则写死 {16,}，--min-len 只做事后过滤，设 8 也搜不到 8~15 的短串 → 按 min_len 动态生成。"""
    n = max(4, min_len)
    b64 = re.compile(r"[A-Za-z0-9+/_-]{%d,}={0,2}" % n)
    hx = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{%d,}(?![0-9a-fA-F])" % n)
    return b64, hx


def try_b64(tok: str):
    s = tok.replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    for cand in (s + "=" * pad, s):
        try:
            raw = base64.b64decode(cand, validate=False)
            if len(raw) >= 4:
                return raw
        except (binascii.Error, ValueError):
            continue
    return None


def printable_ratio(raw: bytes) -> float:
    if not raw:
        return 0.0
    ok = sum(1 for b in raw if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(raw)


def main():
    ap = argparse.ArgumentParser(description="找文本/文件里的 Base64/Hex 长串并解码（可打印或含 flag 的报出来）",
                                 epilog="示例: b64_hunt.py --file notes.txt --json")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--file", help="要扫的文件（文本或二进制都行）")
    g.add_argument("--text", help="直接给文本")
    ap.add_argument("--min-len", type=int, default=16, help="最短 token 长度（默认 16）")
    ap.add_argument("--max", type=int, default=30, help="最多报几个（默认 30）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if a.file:
        if not os.path.isfile(a.file):
            return fail("文件不存在: %s" % a.file, 2)
        try:
            with open(a.file, "rb") as f:
                text = f.read().decode("utf-8", "replace")
        except OSError as e:
            return fail("读取失败: %s" % e)
    else:
        text = a.text or ""
    results, seen = [], set()

    def add(kind, tok, raw):
        key = (kind, tok)
        if key in seen or raw is None or len(raw) < 4:
            return
        seen.add(key)
        pr = printable_ratio(raw)
        dec = raw.decode("utf-8", "replace")
        has_flag = bool(FLAG_RE.search(dec))
        if not has_flag and pr < 0.85:
            return
        results.append({"kind": kind, "raw": tok[:80], "raw_len": len(tok),
                        "decoded_preview": "".join(c if 32 <= ord(c) < 127 or c in "\n\t" else "." for c in dec)[:160].replace("\n", " "),
                        "printable_ratio": round(pr, 2), "flag": (FLAG_RE.search(dec).group(0) if has_flag else "")})

    b64_re, hex_re = make_patterns(a.min_len)
    for m in b64_re.finditer(text):
        tok = m.group(0)
        if len(tok) < a.min_len:
            continue
        add("base64", tok, try_b64(tok))
    for m in hex_re.finditer(text):
        tok = m.group(0)
        if len(tok) < a.min_len or len(tok) % 2:
            continue
        try:
            add("hex", tok, bytes.fromhex(tok))
        except ValueError:
            pass
    log = ["[base64/hex 猎手] 命中可解码 token %d 个（min-len=%d）" % (len(results), a.min_len)]
    for r in results[:a.max]:
        log.append("  [%s] len=%-3d %s%s" % (r["kind"], r["raw_len"], r["raw"][:40], ("  flag=" + r["flag"]) if r["flag"] else ""))
        log.append("         → %s" % r["decoded_preview"][:120])
    if not results:
        log.append("  （没有解码后可打印的 token；可调小 --min-len 再试）")
    payload = {"ok": True, "count": len(results), "results": results[:a.max]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())