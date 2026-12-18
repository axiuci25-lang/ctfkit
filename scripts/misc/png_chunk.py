#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""png_chunk.py — PNG 块查看 + LSB 提取（CTFkit · Misc 首批 5 个原创示范之一）

功能：
  * 列出 PNG 所有 chunk（类型 / 长度 / CRC 是否正确），打印 IHDR 关键参数；
  * 打印文本块（tEXt / zTXt / iTXt）里的内容 —— 常见藏 flag 位置；
  * 加 --lsb 时：解压 IDAT、反滤波，提取 8bit 灰度/RGB/RGBA 像素的最低有效位并尝试还原文本。

用法示例：
    python scripts/misc/png_chunk.py --file tricky.png
    python scripts/misc/png_chunk.py --file lsb.png --lsb
    python scripts/misc/png_chunk.py --file lsb.png --lsb --json
"""
import argparse
import json
import os
import re
import struct
import sys
import zlib

PNG_SIG = b"\x89PNG\r\n\x1a\n"
FLAG_RE = re.compile(r"(flag|ctf|ctfshow|isctf|jxq|nssctf|hitcon|actf)\{[^}\r\n]{1,200}\}", re.I)
COLOR_TYPES = {0: "灰度", 2: "RGB", 3: "调色板", 4: "灰度+Alpha", 6: "RGBA"}


def parse_chunks(data: bytes):
    if data[:8] != PNG_SIG:
        raise ValueError("不是 PNG（签名不对）")
    off, chunks = 8, []
    while off + 8 <= len(data):
        ln, typ = struct.unpack(">I4s", data[off:off + 8])
        if off + 12 + ln > len(data):
            chunks.append({"type": typ.decode("latin1"), "len": ln, "data": b"", "crc_ok": False, "truncated": True})
            break
        body = data[off + 8:off + 8 + ln]
        crc_stored = struct.unpack(">I", data[off + 8 + ln:off + 12 + ln])[0]
        crc_calc = zlib.crc32(typ + body) & 0xFFFFFFFF
        chunks.append({"type": typ.decode("latin1"), "len": ln, "data": body, "crc_ok": crc_stored == crc_calc})
        off += 12 + ln
        if typ == b"IEND":
            break
    return chunks


def decode_text(chunk):
    """解析 tEXt / zTXt / iTXt，返回 (关键字, 文本) 或 None。"""
    t, d = chunk["type"], chunk["data"]
    try:
        if t == "tEXt":
            k, v = d.split(b"\x00", 1)
            return k.decode("latin1"), v.decode("latin1")
        if t == "zTXt":
            k, rest = d.split(b"\x00", 1)
            return k.decode("latin1"), zlib.decompress(rest[1:]).decode("latin1")
        if t == "iTXt":
            k, rest = d.split(b"\x00", 1)
            comp_flag = rest[0]
            rest = rest[2:]
            _lang, rest = rest.split(b"\x00", 1)
            _trans, text = rest.split(b"\x00", 1)
            if comp_flag:
                text = zlib.decompress(text)
            return k.decode("latin1"), text.decode("utf-8", "replace")
    except Exception:
        return None
    return None


def unfilter(raw: bytes, width: int, height: int, bpp: int) -> bytes:
    """PNG 扫描线反滤波（filter 0..4），bpp = 每像素字节数。"""
    stride = width * bpp
    out = bytearray()
    prev = bytearray(stride)
    pos = 0
    for _y in range(height):
        ft = raw[pos]
        pos += 1
        line = bytearray(raw[pos:pos + stride])
        pos += stride
        if ft == 1:  # Sub
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 255
        elif ft == 2:  # Up
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 255
        elif ft == 3:  # Average
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((a + prev[i]) >> 1)) & 255
        elif ft == 4:  # Paeth
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pr) & 255
        # ft == 0：原样
        out += line
        prev = line
    return bytes(out)


def lsb_extract(pixels: bytes, channels: int) -> bytes:
    """取每个像素前 3 个通道（灰度看第 1 个）的最低位，MSB 优先打包成字节。"""
    bits = []
    take = 1 if channels <= 2 else 3
    for i in range(0, len(pixels) - channels + 1, channels):
        for c in range(take):
            bits.append(pixels[i + c] & 1)
    out = bytearray()
    for j in range(0, len(bits) - len(bits) % 8, 8):
        v = 0
        for b in bits[j:j + 8]:
            v = (v << 1) | b
        out.append(v)
    return bytes(out)


def show_lsb(data: bytes, width: int, height: int, bitdepth: int, colortype: int, lines, payload):
    if bitdepth != 8 or colortype not in (0, 2, 4, 6):
        lines.append("[LSB] 暂只支持 8bit 灰度/RGB/RGBA（这张图 bitdepth=%d colortype=%d，%s）" % (
            bitdepth, colortype, COLOR_TYPES.get(colortype, "?")))
        return
    if width * height > 4_000_000:
        lines.append("[LSB] 图像太大（%dx%d），跳过 LSB 提取（>400 万像素）" % (width, height))
        return
    bpp = {0: 1, 2: 3, 4: 2, 6: 4}[colortype]
    idat = b"".join(c["data"] for c in parse_chunks(data) if c["type"] == "IDAT")
    try:
        raw = zlib.decompress(idat)
    except Exception as ex:
        lines.append("[LSB] IDAT 解压失败：%s" % ex)
        return
    if len(raw) < height * (1 + width * bpp):
        lines.append("[LSB] IDAT 长度不足，可能不完整")
        return
    pixels = unfilter(raw, width, height, bpp)[:height * width * bpp]
    extracted = lsb_extract(pixels, bpp)
    printable = "".join(chr(b) if 32 <= b < 127 else ("\n" if b == 10 else "·") for b in extracted[:96])
    m = FLAG_RE.search(extracted.decode("latin1"))
    lines.append("[LSB] 提取出 %d 字节（RGB 最低位，MSB 优先）：" % len(extracted))
    lines.append("      %s" % printable)
    if m:
        lines.append("      ★ 发现 flag 特征：%s" % m.group(0))
    payload["lsb"] = {"bytes": len(extracted), "preview": printable, "flag": m.group(0) if m else None}


def main():
    ap = argparse.ArgumentParser(description="PNG 块查看（chunk/CRC/文本块）+ LSB 提取",
                                 epilog="示例: png_chunk.py --file tricky.png --lsb")
    ap.add_argument("--file", required=True, help="PNG 文件路径")
    ap.add_argument("--lsb", action="store_true", help="顺带做 LSB 最低位提取（8bit 灰度/RGB/RGBA）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if not os.path.isfile(a.file):
        print("[!] 文件不存在: %s" % a.file, file=sys.stderr)
        return 2
    data = open(a.file, "rb").read()
    lines = ["[文件] %s（%d 字节）" % (os.path.basename(a.file), len(data))]
    payload = {"ok": True, "file": a.file, "size": len(data), "chunks": [], "texts": [], "ihdr": None}

    try:
        chunks = parse_chunks(data)
    except ValueError as ex:
        print("[!] %s" % ex, file=sys.stderr)
        return 2

    lines.append("[Chunk 列表] 共 %d 个：" % len(chunks))
    flags = []
    for c in chunks:
        mark = "CRC✓" if c["crc_ok"] else "CRC✗"
        lines.append("  %-4s len=%-7d %s" % (c["type"], c["len"], mark))
        payload["chunks"].append({"type": c["type"], "len": c["len"], "crc_ok": c["crc_ok"]})
        if not c["crc_ok"]:
            flags.append("chunk %s 的 CRC 不对（可能被手改过数据）" % c["type"])
        if c["type"] in ("tEXt", "zTXt", "iTXt"):
            kv = decode_text(c)
            if kv:
                lines.append("       └ 文本块 %r = %r %s" % (kv[0], kv[1][:200], "★ 含 flag 特征" if FLAG_RE.search(kv[1]) else ""))
                payload["texts"].append({"key": kv[0], "text": kv[1]})
        if c["type"] == "IHDR" and len(c["data"]) >= 13:
            w, h, bd, ct, comp, filt, inter = struct.unpack(">IIBBBBB", c["data"][:13])
            payload["ihdr"] = {"width": w, "height": h, "bitdepth": bd, "colortype": ct, "interlace": inter}
            lines.append("       └ IHDR：%dx%d，bitdepth=%d，colortype=%d（%s），interlace=%d" % (
                w, h, bd, ct, COLOR_TYPES.get(ct, "?"), inter))

    ihdr = payload["ihdr"]
    if a.lsb and ihdr:
        if ihdr["interlace"] != 0:
            lines.append("[LSB] 隔行扫描（interlace=1）图片暂不支持")
        else:
            show_lsb(data, ihdr["width"], ihdr["height"], ihdr["bitdepth"], ihdr["colortype"], lines, payload)

    for f in flags:
        lines.append("[注意] " + f)
    if not flags:
        lines.append("[校验] 所有 chunk CRC 正确")
    if "lsb" not in payload and a.lsb:
        payload["lsb"] = None
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())