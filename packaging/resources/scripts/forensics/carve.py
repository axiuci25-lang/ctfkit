#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""carve.py — 从任意二进制里按魔数雕刻/恢复内嵌文件（CTFkit · 取证 forensics 原创 · 第 14 轮）

支持雕刻：PNG（IEND）、JPEG（FFD9）、GIF（3B 尾）、PDF（%%EOF）、ZIP（EOCD）、7z / ELF（到文件尾，大小近似）。
典型场景：图片末尾拼了个 zip、磁盘镜像/内存镜像里混着多张图、流量导出物里藏着压缩包。
加 --extract 目录 会把雕刻出来的文件真正写盘。

用法示例：
    python scripts/forensics/carve.py --file suspicious.png
    python scripts/forensics/carve.py --file dump.bin --extract out_dir --json
"""
import argparse
import json
import os
import struct
import sys


def find_all(data: bytes, sig: bytes):
    i = 0
    while True:
        i = data.find(sig, i)
        if i < 0:
            return
        yield i
        i += 1


def carve_one(data: bytes, kind: str, start: int):
    """返回 (size, complete) 或 None。"""
    if kind == "png":
        end = data.find(b"IEND", start)
        if end >= 0 and end + 8 <= len(data):
            return end + 8 - start, True
        return len(data) - start, False
    if kind == "jpg":
        end = data.find(b"\xff\xd9", start + 3)
        if end >= 0:
            return end + 2 - start, True
        return len(data) - start, False
    if kind == "gif":
        end = data.find(b"\x3b", start + 6)
        if end >= 0:
            return end + 1 - start, True
        return len(data) - start, False
    if kind == "pdf":
        end = data.find(b"%%EOF", start)
        if end >= 0:
            return end + 5 - start, True
        return len(data) - start, False
    if kind == "zip":
        pos = start
        while True:
            pos = data.find(b"PK\x05\x06", pos)
            if pos < 0:
                break
            if pos + 22 <= len(data):
                clen = struct.unpack("<H", data[pos + 20:pos + 22])[0]
                end = pos + 22 + clen
                if end <= len(data):
                    return end - start, True
            pos += 4
        return len(data) - start, False
    return len(data) - start, False


SIGS = [
    ("png", b"\x89PNG\r\n\x1a\n", "png"),
    ("jpg", b"\xff\xd8\xff", "jpg"),
    ("gif", b"GIF89a", "gif"),
    ("gif", b"GIF87a", "gif"),
    ("pdf", b"%PDF-", "pdf"),
    ("zip", b"PK\x03\x04", "zip"),
    ("7z", b"7z\xbc\xaf\x27\x1c", "7z"),
    ("elf", b"\x7fELF", "elf"),
]


def main():
    ap = argparse.ArgumentParser(description="从二进制里按魔数雕刻内嵌文件（PNG/JPG/GIF/PDF/ZIP/7z/ELF）",
                                 epilog="示例: carve.py --file dump.bin --extract out_dir --json")
    ap.add_argument("--file", required=True, help="要雕刻的二进制文件")
    ap.add_argument("--extract", default="", help="可选：把雕刻出的文件写到此目录")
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
    except Exception as e:
        return fail("读取失败: %s" % e)
    cands = []
    for name, sig, ext in SIGS:
        for pos in find_all(data, sig):
            r = carve_one(data, name, pos)
            cands.append({"type": name, "ext": ext, "offset": pos, "size": r[0], "complete": r[1]})
    cands.sort(key=lambda x: (x["offset"], -x["size"]))
    found, last_end = [], -1
    for c in cands:
        if c["offset"] < last_end:
            continue  # 落在已雕刻出来的文件内部 → 视为其内容，不重复报
        found.append(c)
        last_end = max(last_end, c["offset"] + c["size"])
    extracted = 0
    outdir = a.extract
    if outdir and found:
        try:
            os.makedirs(outdir, exist_ok=True)
            for i, c in enumerate(found):
                with open(os.path.join(outdir, "%02d_%s.%s" % (i, c["type"], c["ext"])), "wb") as f:
                    f.write(data[c["offset"]:c["offset"] + c["size"]])
                extracted += 1
        except Exception as e:
            return fail("写出失败: %s" % e)
    log = ["[雕刻] %s | %d 字节 | 命中 %d 个内嵌文件%s" % (os.path.basename(a.file), len(data), len(found),
                                                   (" | 已导出 %d 个 → %s" % (extracted, outdir)) if outdir else "")]
    for c in found[:40]:
        log.append("  @%-8d %-4s %7d 字节 %s" % (c["offset"], c["type"], c["size"], "完整" if c["complete"] else "未找到结束标记(近似到文件尾)"))
    if not found:
        log.append("  （没有命中常见魔数；试试 misc_strings_entropy 看可读串）")
    payload = {"ok": True, "file": a.file, "size": len(data), "count": len(found), "found": found[:60],
               "extracted": extracted, "extract_dir": outdir or ""}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())