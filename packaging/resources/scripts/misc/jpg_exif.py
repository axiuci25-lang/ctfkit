#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""jpg_exif.py — JPEG 段结构 / EXIF / 注释 / 尾部附加数据速查（CTFkit · Misc 扩展原创）

解析：SOI 之后各段（APPn / DQT / DHT / SOF0 / SOS / COM / EOI）、EXIF APP1（TIFF 头 + IFD0/ExifIFD/GPS 常见标签）、
COM 注释、EOI 之后的「尾部附加数据」（CTF 常见藏东西处：追加 zip / 文本 / flag）。

用法示例：
    python scripts/misc/jpg_exif.py --file secret.jpg
    python scripts/misc/jpg_exif.py --file secret.jpg --json
"""
import argparse
import json
import struct
import sys

TAG_NAMES = {
    0x0100: "ImageWidth", 0x0101: "ImageLength", 0x010E: "ImageDescription", 0x010F: "Make", 0x0110: "Model",
    0x0112: "Orientation", 0x011A: "XResolution", 0x011B: "YResolution", 0x011C: "PlanarConfiguration",
    0x0128: "ResolutionUnit", 0x0131: "Software", 0x0132: "DateTime", 0x013B: "Artist", 0x8298: "Copyright",
    0x8769: "ExifIFDPointer", 0x8825: "GPSInfoIFDPointer", 0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized",
    0x9286: "UserComment", 0x9290: "SubsecTime", 0x9291: "SubsecTimeOriginal", 0xA002: "PixelXDimension",
    0xA003: "PixelYDimension", 0xA434: "LensModel",
    0x0001: "GPSLatitudeRef", 0x0002: "GPSLatitude", 0x0003: "GPSLongitudeRef", 0x0004: "GPSLongitude",
    0x0005: "GPSAltitudeRef", 0x0006: "GPSAltitude",
}
TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def _decode_ifd(data: bytes, tiff: int, off: int, endian: str, names=None, depth=0):
    """解析一个 IFD；返回 (entries dict, 下一个 IFD 偏移)。"""
    names = names or TAG_NAMES
    out = {}
    try:
        n = struct.unpack_from(endian + "H", data, tiff + off)[0]
    except Exception:
        return out, 0
    for i in range(n):
        p = tiff + off + 2 + i * 12
        try:
            tag, typ, cnt = struct.unpack_from(endian + "HHI", data, p)
        except Exception:
            break
        sz = TYPE_SIZE.get(typ, 1) * cnt
        raw_off = p + 8
        voff = raw_off if sz <= 4 else tiff + struct.unpack_from(endian + "I", data, p + 8)[0]
        name = names.get(tag, "0x%04X" % tag)
        val = None
        try:
            if typ == 2:  # ASCII
                val = data[voff:voff + cnt].split(b"\x00")[0].decode("utf-8", "replace")
            elif typ == 3:  # SHORT
                val = [struct.unpack_from(endian + "H", data, voff + 2 * k)[0] for k in range(cnt)]
                if len(val) == 1:
                    val = val[0]
            elif typ == 4:  # LONG
                val = [struct.unpack_from(endian + "I", data, voff + 4 * k)[0] for k in range(cnt)]
                if len(val) == 1:
                    val = val[0]
            elif typ in (5, 10) and cnt <= 4:  # RATIONAL
                val = []
                for k in range(cnt):
                    num, den = struct.unpack_from(endian + "II", data, voff + 8 * k)
                    val.append("%d/%d" % (num, den or 1))
                val = " ".join(val)
            else:
                val = data[voff:voff + min(sz, 32)].hex() + ("…" if sz > 32 else "")
        except Exception:
            val = "(解析失败)"
        out[name] = val
    # 顺着 ExifIFD / GPSIFD 再各看一眼（只下一层）
    if depth == 0:
        for key, sub in (("ExifIFDPointer", "ExifIFD"), ("GPSInfoIFDPointer", "GPS")):
            v = out.get(key)
            if isinstance(v, int) and v > 0:
                sub_entries, _ = _decode_ifd(data, tiff, v, endian, names, depth + 1)
                for k, sv in sub_entries.items():
                    out[sub + "." + k] = sv
    try:
        nxt = struct.unpack_from(endian + "I", data, tiff + off + 2 + n * 12)[0]
    except Exception:
        nxt = 0
    return out, nxt


def parse_exif(app1: bytes):
    if not app1.startswith(b"Exif\x00\x00"):
        return None
    tiff = 6
    bo = app1[tiff:tiff + 2]
    endian = "<" if bo == b"II" else ">" if bo == b"MM" else None
    if not endian:
        return {"error": "未知字节序 %r" % bo}
    ifd0_off = struct.unpack_from(endian + "I", app1, tiff + 4)[0]
    entries, _ = _decode_ifd(app1, tiff, ifd0_off, endian)
    return entries


def parse_jpeg(data: bytes):
    segs = []
    exif = None
    comments = []
    pos = 2
    sof = None
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            segs.append({"marker": "EOI", "offset": pos - 2, "size": 0})
            break
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            continue
        if pos + 2 > len(data):
            break
        length = struct.unpack_from(">H", data, pos)[0]
        payload = data[pos + 2: pos + length]
        name = {0xE0: "APP0", 0xE1: "APP1", 0xE2: "APP2", 0xFE: "COM", 0xDB: "DQT", 0xC4: "DHT", 0xDD: "DRI"}.get(
            marker, "SOF%d" % (marker - 0xC0) if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC) else
            "SOS" if marker == 0xDA else "0xFF%02X" % marker)
        segs.append({"marker": name, "offset": pos - 2, "size": length + 2})
        if marker == 0xE1 and payload.startswith(b"Exif\x00\x00") and exif is None:
            exif = parse_exif(payload)
        if marker == 0xFE:
            comments.append(payload.decode("utf-8", "replace"))
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC) and sof is None and len(payload) >= 6:
            h, w = struct.unpack_from(">HH", payload, 1)
            sof = {"width": w, "height": h, "precision": payload[0], "components": payload[5]}
        if marker == 0xDA:
            # 扫描数据直到 EOI：从载荷后的下一位置起找 FFD9
            scan_start = pos + length
            eoi = data.rfind(b"\xFF\xD9")
            tail = data[eoi + 2:] if eoi >= scan_start else b""
            return segs, exif, comments, sof, tail
        pos += length
    return segs, exif, comments, sof, b""


def main():
    ap = argparse.ArgumentParser(description="JPEG 段结构 / EXIF / 注释 / EOI 后附加数据速查",
                                 epilog="示例: jpg_exif.py --file secret.jpg")
    ap.add_argument("--file", required=True, help="JPEG 文件路径")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        data = open(a.file, "rb").read()
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False) if a.json else "[!] 读文件失败: %s" % e)
        return 2
    if data[:2] != b"\xFF\xD8":
        msg = "不是 JPEG（缺少 FFD8 文件头，实际开头 %s）" % data[:4].hex()
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    segs, exif, comments, sof, tail = parse_jpeg(data)
    lines = ["[文件] %s（%d 字节）" % (a.file, len(data)),
             "[段] 共 %d 段：%s" % (len(segs), " ".join("%s(%d)" % (s["marker"], s["size"]) for s in segs[:24]) + (" …" if len(segs) > 24 else ""))]
    if sof:
        lines.append("[尺寸] %d × %d，精度 %d bit，分量 %d" % (sof["width"], sof["height"], sof["precision"], sof["components"]))
    if exif:
        lines.append("[EXIF] %d 个标签：" % len(exif))
        for k, v in exif.items():
            lines.append("  %-24s = %s" % (k, str(v)[:100]))
    if comments:
        lines.append("[COM 注释] %s" % " | ".join(repr(c[:120]) for c in comments))
    if tail:
        txt = tail.decode("utf-8", "replace")
        lines.append("[EOI 之后附加数据] %d 字节：%r" % (len(tail), txt[:120]))
    if not exif and not comments and not tail:
        lines.append("[提示] 没有 EXIF / 注释 / 尾部附加数据，试试 strings 或 stego_check。")
    payload = {"ok": True, "file": a.file, "size": len(data), "segments": segs, "sof": sof,
               "exif": exif, "comments": comments, "tail_len": len(tail), "tail_hex": tail[:256].hex()}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())