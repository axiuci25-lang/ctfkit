#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pdf_text.py — 从 PDF 里抽文本/字符串找 flag（含 FlateDecode 解压 + Tj/TJ 文本操作符）（CTFkit · 取证 forensics 原创 · 第 16 轮）

CTF 的 PDF 题常把 flag 藏在内容流里（可能是 zlib 压缩的 stream）：本工具遍历所有 `stream…endstream`，
尝试 zlib 解压，提取 `(text) Tj`、`[(a) -20 (b)] TJ` 形式的文本片段，也收集明文里的可打印串；
--grep 过滤包含关键字的文本行，并自动抓 flag{…} 形态。

用法示例：
    python scripts/forensics/pdf_text.py --file challenge.pdf
    python scripts/forensics/pdf_text.py --file challenge.pdf --grep flag --json
"""
import argparse
import json
import os
import re
import sys
import zlib

FLAG_RE = re.compile(r"(?:flag|ctf|nctf|nssctf|iscc)\{[^}\r\n]{1,200}\}", re.I)
STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.S)
TEXT_RE = re.compile(rb"\(((?:\\.|[^\\()])*)\)\s*(?:Tj|'|\")")


def unescape(raw: bytes) -> str:
    out = bytearray()
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == 0x5C and i + 1 < len(raw):  # backslash
            n = raw[i + 1]
            mp = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
            if n in mp:
                out.append(mp[n]); i += 2
            elif 48 <= n <= 55:  # octal
                j, val = i + 1, 0
                while j < len(raw) and j < i + 4 and 48 <= raw[j] <= 55:
                    val = val * 8 + raw[j] - 48; j += 1
                out.append(val & 0xFF); i = j
            else:
                out.append(n); i += 2
        else:
            out.append(c); i += 1
    return out.decode("utf-8", "replace")


def printable(b: bytes, limit=300) -> str:
    s = "".join(chr(c) if 32 <= c < 127 or c in (9, 10, 13) else "." for c in b[:limit])
    return re.sub(r"\.{4,}", "...", s)


def main():
    ap = argparse.ArgumentParser(description="从 PDF 提取文本（zlib stream 解压 + Tj/TJ）并找 flag 串/关键字",
                                 epilog="示例: pdf_text.py --file challenge.pdf --grep flag --json")
    ap.add_argument("--file", required=True, help="PDF 文件")
    ap.add_argument("--grep", default="", help="只列出含该关键字的文本行（不区分大小写）")
    ap.add_argument("--max", type=int, default=30, help="最多列多少条文本片段")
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
    except OSError as e:
        return fail("读取失败: %s" % e)
    if not data.startswith(b"%PDF-"):
        return fail("不是 PDF 文件（缺少 %PDF- 头）")
    raw_streams = STREAM_RE.findall(data)
    zlib_ok, texts, flags, binary_streams = 0, [], set(), 0
    for raw in raw_streams:
        blob = raw
        if raw[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e"):
            try:
                blob = zlib.decompress(raw); zlib_ok += 1
            except Exception:
                try:
                    blob = zlib.decompressobj().decompress(raw); zlib_ok += 1
                except Exception:
                    pass
        else:
            binary_streams += 1
        for m in TEXT_RE.finditer(blob):
            t = unescape(m.group(1))
            if t.strip():
                texts.append({"text": t[:200], "compressed": blob is not raw})
        # 字体是 CID/Identity-H 时 ( ) 里是乱码，退化为抽可打印串
        txt_all = printable(blob, 4000)
        for m in FLAG_RE.finditer(txt_all.replace(" ", "")):
            flags.add(m.group(0))
        for m in FLAG_RE.finditer(blob.decode("latin-1", "replace")):
            flags.add(m.group(0))
    kw = a.grep.lower()
    if kw:
        texts = [t for t in texts if kw in t["text"].lower()]
    log = ["[PDF 文本] %s | stream %d 个（zlib 解压成功 %d）| 文本片段 %d | flag 命中 %d" % (
        os.path.basename(a.file), len(raw_streams), zlib_ok, len(texts), len(flags))]
    for t in texts[:a.max]:
        log.append("  %s%s" % ("[z] " if t["compressed"] else "    ", t["text"].replace("\n", " ")[:160]))
    for fl in sorted(flags)[:a.max]:
        log.append("  [flag] %s" % fl)
    if not raw_streams:
        log.append("  （没有 stream…endstream；可能是畸形/被截断 PDF）")
    elif not texts:
        log.append("  （没抽到 (..)Tj 文本：字体可能是 CID/Identity-H，请结合 misc_strings_entropy / forensics_carve 看原始流）")
    payload = {"ok": True, "stream_count": len(raw_streams), "zlib_ok": zlib_ok, "text_count": len(texts),
               "texts": texts[:a.max], "flags": sorted(flags)[:a.max]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())