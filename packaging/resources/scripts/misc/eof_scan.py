#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""eof_scan.py — 文件 EOF 尾部附加数据检测（CTFkit · misc 原创）

识别常见格式（PNG/JPEG/GIF/ZIP/PDF）的正式结尾，统计其后的尾部附加数据、
可打印比例与熵值，适合隐写/拼接文件（图种、zip 追加、flag 藏在尾部）快速定位。
"""
import argparse
import json
import math
import sys


def entropy(b):
    if not b:
        return 0.0
    freq = {}
    for x in b:
        freq[x] = freq.get(x, 0) + 1
    n = len(b)
    return round(-sum((c / n) * math.log2(c / n) for c in freq.values()), 3)


def detect_end(data):
    """返回 (format, end_offset, note) 或 (fmt, None, note)。"""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        i = data.rfind(b"IEND")
        if i >= 0:
            end = i + 8  # IEND chunk: type(4)+crc(4), length field 4 bytes before type
            return "png", min(len(data), end), "last IEND chunk"
        return "png", None, "IEND not found"
    if data.startswith(b"\xff\xd8"):
        i = data.rfind(b"\xff\xd9")
        if i >= 0:
            return "jpeg", i + 2, "last FFD9"
        return "jpeg", None, "FFD9 not found"
    if data.startswith((b"GIF87a", b"GIF89a")):
        i = data.rfind(b"\x3b")
        if i >= 0:
            return "gif", i + 1, "last 0x3B trailer"
        return "gif", None, "0x3B trailer not found"
    if data.startswith(b"%PDF-"):
        i = data.rfind(b"%%EOF")
        if i >= 0:
            end = i + 5
            while end < len(data) and data[end:end + 1] in (b"\r", b"\n"):
                end += 1
            return "pdf", end, "last %%EOF"
        return "pdf", None, "%%EOF not found"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        i = data.rfind(b"PK\x05\x06")
        if i >= 0 and i + 22 <= len(data):
            comment_len = int.from_bytes(data[i + 20:i + 22], "little")
            end = i + 22 + comment_len
            if end <= len(data):
                return "zip", end, "EOCD + comment"
            return "zip", i + 22, "EOCD comment truncated"
        return "zip", None, "EOCD not found"
    # 未知格式：尝试常见魔数命名
    for magic, name in [(b"Rar!\x1a\x07", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"),
                        (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\x7fELF", "elf")]:
        if data.startswith(magic):
            return name, None, "no generic trailer known"
    return "unknown", None, "unknown format"


def main():
    ap = argparse.ArgumentParser(description="EOF 尾部附加数据检测")
    ap.add_argument("--file", required=True, help="待检查文件")
    ap.add_argument("--preview", type=int, default=64, help="尾部预览字节数（默认 64）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        if a.preview <= 0:
            raise ValueError("--preview 必须 >0")
        with open(a.file, "rb") as f:
            data = f.read()
    except (ValueError, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2
    if not data:
        print(json.dumps({"ok": False, "error": "文件为空"}, ensure_ascii=False)); return 2
    fmt, end, note = detect_end(data)
    trailing = b""
    if end is not None and 0 <= end < len(data):
        trailing = data[end:]
    preview = trailing[:a.preview]
    printable = sum(1 for x in preview if 32 <= x < 127 or x in (9, 10, 13))
    pr = round(printable / len(preview), 3) if preview else 0.0
    findings = []
    if trailing:
        findings.append({"rule": "eof_trailing_data", "severity": "medium",
                         "message": "正式结尾后还有 %d 字节附加数据" % len(trailing),
                         "fix": "用 dd/foremost 提取尾部；检查是否藏 flag/zip/图片"})
    elif end is None:
        findings.append({"rule": "eof_trailer_missing", "severity": "low",
                         "message": "未找到标准结尾标记（可能被截断或不是该格式）",
                         "fix": "核对文件头与长度，尝试 --list 或重新获取原文件"})
    verdict = "trailing" if trailing else ("clean" if end is not None else "suspicious")
    r = {"ok": True, "file": a.file, "size": len(data), "format": fmt, "note": note,
         "declared_end": end, "trailing_size": len(trailing), "trailing_offset": end,
         "trailing_preview_hex": preview.hex(), "trailing_preview_ascii": "".join(chr(x) if 32 <= x < 127 else "." for x in preview),
         "printable_ratio": pr, "trailing_entropy": entropy(preview),
         "has_trailing": bool(trailing), "findings": findings, "verdict": verdict}
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[eof_scan] format=%s size=%d end=%s trailing=%d verdict=%s" %
              (fmt, len(data), end, len(trailing), verdict))
        if trailing:
            print("  preview: %s |%s|" % (preview.hex(), r["trailing_preview_ascii"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)