#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mp4_atoms.py — MP4 / ISO BMFF 盒子结构解析（CTFkit · misc 原创）

解析 MP4/MOV 顶层及常见容器盒子（moov/trak/mdia/minf/stbl）：类型、偏移、大小、
ftyp 品牌、尾部残留字节，快速定位隐藏数据与结构异常。
"""
import argparse
import json
import struct
import sys

CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"udta"}
MAX_DEPTH = 4


def parse_boxes(data, start, end, depth, boxes, warnings, max_depth):
    off = start
    while off + 8 <= end:
        size = struct.unpack(">I", data[off:off + 4])[0]
        btype = data[off + 4:off + 8]
        header = 8
        if size == 1:
            if off + 16 > end:
                warnings.append("truncated largesize at 0x%x" % off)
                break
            size = struct.unpack(">Q", data[off + 8:off + 16])[0]
            header = 16
        elif size == 0:
            size = end - off
        if size < header or off + size > end:
            warnings.append("invalid box size at 0x%x (size=%d, type=%r)" % (off, size, btype))
            break
        name = btype.decode("latin1").strip() or "????"
        boxes.append({"type": name, "offset": off, "size": size, "header_size": header, "depth": depth})
        if btype in CONTAINERS and depth < max_depth:
            parse_boxes(data, off + header, off + size, depth + 1, boxes, warnings, max_depth)
        off += size
    return off


def main():
    ap = argparse.ArgumentParser(description="MP4 / ISO BMFF 盒子解析")
    ap.add_argument("--file", required=True, help="MP4/MOV/M4A 文件")
    ap.add_argument("--max-depth", type=int, default=MAX_DEPTH, help="最大嵌套深度（默认 4）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        if a.max_depth < 1 or a.max_depth > 8:
            raise ValueError("--max-depth 范围 1..8")
        with open(a.file, "rb") as f:
            data = f.read()
    except (ValueError, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2
    if len(data) < 8:
        print(json.dumps({"ok": False, "error": "文件太小，不足 8 字节"}, ensure_ascii=False)); return 2
    boxes, warnings = [], []
    end_off = parse_boxes(data, 0, len(data), 0, boxes, warnings, a.max_depth)
    trailing = data[end_off:] if end_off < len(data) else b""
    major_brand, minor_version, compatible = None, None, []
    ftyp = next((b for b in boxes if b["type"] == "ftyp" and b["depth"] == 0), None)
    if ftyp:
        o = ftyp["offset"] + ftyp["header_size"]
        f_end = ftyp["offset"] + ftyp["size"]
        if o + 8 <= f_end:
            major_brand = data[o:o + 4].decode("latin1", "replace")
            minor_version = struct.unpack(">I", data[o + 4:o + 8])[0]
            p = o + 8
            while p + 4 <= f_end:
                compatible.append(data[p:p + 4].decode("latin1", "replace"))
                p += 4
    top_types = [b["type"] for b in boxes if b["depth"] == 0]
    findings = []
    if trailing:
        findings.append({"rule": "mp4_trailing_data", "severity": "medium",
                         "message": "最后一个盒子后还有 %d 字节尾部数据" % len(trailing),
                         "fix": "提取尾部字节检查隐藏文件/flag"})
    if not ftyp:
        findings.append({"rule": "mp4_missing_ftyp", "severity": "low",
                         "message": "缺少 ftyp 盒子（可能不是标准 MP4 或已损坏）", "fix": "确认文件头与来源"})
    if warnings:
        findings.append({"rule": "mp4_box_corrupt", "severity": "medium",
                         "message": "盒子结构异常：%s" % "; ".join(warnings[:3]), "fix": "检查截断或手工构造的盒子"})
    if "free" in top_types or "skip" in top_types:
        findings.append({"rule": "mp4_free_box", "severity": "low",
                         "message": "存在 free/skip 填充盒（可能藏数据）", "fix": "导出 free/skip 盒内容查看"})
    verdict = "suspicious" if any(f["severity"] in ("high", "medium") for f in findings) else ("low" if findings else "clean")
    r = {"ok": True, "file": a.file, "size": len(data), "major_brand": major_brand,
         "minor_version": minor_version, "compatible_brands": compatible,
         "box_count": len(boxes), "top_level_types": top_types,
         "boxes": boxes[:200], "truncated_boxes": len(boxes) > 200,
         "trailing_size": len(trailing), "trailing_hex": trailing[:64].hex(),
         "warnings": warnings, "findings": findings, "verdict": verdict}
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[mp4_atoms] %d 个盒子, brand=%s, 尾部 %d 字节, verdict=%s" %
              (len(boxes), major_brand, len(trailing), verdict))
        for b in boxes[:20]:
            print("  %s%-4s off=%d size=%d" % ("  " * b["depth"], b["type"], b["offset"], b["size"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)