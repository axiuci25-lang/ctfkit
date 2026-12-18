#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mem_scan.py —— 内存镜像 / 进程转储扫描器。

三种用法：
  1) 抽字符串：从 .dmp / .raw / 进程内存转储里抽 ASCII 与 UTF-16LE 字符串；
  2) 特征定位：按十六进制模式（支持 ?? 通配）找字节序列，并打印上下文；
  3) 落结果：结果写 JSONL，交给 10_batch/batch_collect.py 汇总。

示例：
  python mem_scan.py dump.dmp --strings -n 6
  python mem_scan.py dump.dmp --pattern "66 6c 61 67 7b" -C 32
  python mem_scan.py dump.dmp --pattern "4d 5a ?? ?? 00" --json hits.jsonl
"""
import argparse
import json
import mmap
import os
import re

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def parse_pattern(text):
    """把 "4d 5a ?? 00" 解析成 (pat, mask)；mask 为 0 的位置表示通配。"""
    pat = bytearray()
    mask = bytearray()
    for tok in text.replace(",", " ").split():
        if tok in ("??", "?", "**", ".."):
            pat.append(0x00)
            mask.append(0x00)
        else:
            pat.append(int(tok, 16) & 0xFF)
            mask.append(0xFF)
    if not pat:
        raise SystemExit("模式为空")
    return bytes(pat), bytes(mask)


def scan(mm, pat, mask, limit):
    """分块扫描，返回所有命中偏移（最多 limit 个）。"""
    size = len(mm)
    n = len(pat)
    anchor = next((i for i, m in enumerate(mask) if m), 0)
    needle = bytes([pat[anchor]])
    hits = []
    window = 8 * 1024 * 1024
    pos = 0
    while pos < size and len(hits) < limit:
        end = min(size, pos + window)
        buf = mm[pos:end]
        start = 0
        while True:
            j = buf.find(needle, start)
            if j < 0:
                break
            base = pos + j - anchor
            if base >= 0 and base + n <= size:
                cand = mm[base:base + n]
                if all((cand[i] & mask[i]) == (pat[i] & mask[i])
                       for i in range(n) if mask[i]):
                    hits.append(base)
                    if len(hits) >= limit:
                        return hits
            start = j + 1
        if end >= size:
            break
        pos = end - n + 1
    return hits


def dump_ctx(mm, off, ctx):
    """打印命中点前后 ctx 字节的十六进制 + 可读字符。"""
    lo = max(0, off - ctx)
    hi = min(len(mm), off + ctx)
    data = mm[lo:hi]
    lines = []
    for p in range(0, len(data), 16):
        chunk = data[p:p + 16]
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append("  %08x  %-47s  %s" % (lo + p, " ".join("%02x" % b for b in chunk), txt))
    return "\n".join(lines)


def collect_strings(mm, minlen, want_utf16=True):
    """抽 ASCII 与 UTF-16LE 字符串。"""
    out = []
    for m in ASCII_RE.finditer(mm):
        s = m.group()
        if len(s) >= minlen:
            out.append((m.start(), "ascii", s.decode("ascii", "replace")))
    if want_utf16:
        for m in UTF16_RE.finditer(mm):
            s = m.group()
            if len(s) // 2 >= minlen:
                out.append((m.start(), "utf16", s.decode("utf-16-le", "replace")))
    out.sort(key=lambda x: x[0])
    return out


def main():
    ap = argparse.ArgumentParser(description="内存镜像字符串与特征扫描")
    ap.add_argument("image", help="内存镜像 / 转储文件")
    ap.add_argument("--pattern", "-p", help='十六进制模式，如 "66 6c 61 67" 或 "4d 5a ?? ??"')
    ap.add_argument("--strings", "-s", action="store_true", help="抽字符串")
    ap.add_argument("--no-utf16", action="store_true", help="只抽 ASCII")
    ap.add_argument("--min-len", "-n", type=int, default=6, help="字符串最短长度(默认 6)")
    ap.add_argument("--limit", "-l", type=int, default=50, help="最多命中数(默认 50)")
    ap.add_argument("--context", "-C", type=int, default=16, help="命中点上下文字节数")
    ap.add_argument("--json", help="把结果写进这个 JSONL 文件")
    args = ap.parse_args()

    size = os.path.getsize(args.image)
    print("[*] 镜像 %s  大小 %d 字节 (%.1f MB)" % (args.image, size, size / 1048576.0))
    rows = []
    with open(args.image, "rb") as f:
        if size == 0:
            raise SystemExit("[!] 空文件")
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        if args.pattern:
            pat, mask = parse_pattern(args.pattern)
            hits = scan(mm, pat, mask, args.limit)
            print("[*] 模式 %s  通配位 %d  命中 %d"
                  % (" ".join("%02x" % b for b in pat), mask.count(0), len(hits)))
            for off in hits:
                print("\n[+] 偏移 0x%x (%d)" % (off, off))
                print(dump_ctx(mm, off, args.context))
                rows.append({"kind": "pattern", "offset": off, "offset_hex": hex(off)})
        if args.strings or not args.pattern:
            items = collect_strings(mm, args.min_len, not args.no_utf16)
            print("\n[*] 字符串 %d 条 (最短 %d)" % (len(items), args.min_len))
            for off, enc, s in items[:args.limit]:
                print("  0x%08x  %-5s  %s" % (off, enc, s))
                rows.append({"kind": "string", "offset": off, "enc": enc, "text": s})
        mm.close()

    if args.json:
        with open(args.json, "w", encoding="utf-8") as w:
            for r in rows:
                w.write(json.dumps(r, ensure_ascii=False) + "\n")
        print("[+] 结果写入 %s (%d 行)" % (args.json, len(rows)))


if __name__ == "__main__":
    main()
