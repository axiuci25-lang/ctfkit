#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bmp_lsb.py — BMP 像素 LSB 隐写抽取：按通道取最低位拼字节并预览文本（CTFkit · Misc 原创 · 第 20 轮）

BMP 的像素数据裸着存：24bpp 是 BGR 三字节、32bpp 是 BGRA 四字节、行按 4 字节对齐（height>0 时自下而上）。
隐写常见做法是把文本比特塞进每个像素某通道的最低位（或指定第 n 位）。本工具按通道取 LSB/指定位，MSB-first 拼成字节：
--channel 选 b/g/r/a/all（all=按像素顺序把选中的所有通道依次取位），--bit 选第几位（0=LSB），--max-bytes 限制长度。

用法示例：
    python scripts/misc/bmp_lsb.py --file chal.bmp
    python scripts/misc/bmp_lsb.py --file chal.bmp --channel b --bit 0 --max-bytes 64 --json
"""
import argparse
import json
import os
import struct
import sys


def load_bmp(data: bytes):
    if len(data) < 54 or data[:2] != b"BM":
        raise ValueError("不是 BMP 文件（缺 BM 头）")
    pixel_off = struct.unpack("<I", data[10:14])[0]
    dib_size = struct.unpack("<I", data[14:18])[0]
    if dib_size < 40:
        raise ValueError("不支持的 BMP DIB 头（size=%d）" % dib_size)
    w, h = struct.unpack("<ii", data[18:26])
    bpp = struct.unpack("<H", data[28:30])[0]
    comp = struct.unpack("<I", data[30:34])[0]
    if comp != 0:
        raise ValueError("只支持无压缩 BMP（compression=%d）" % comp)
    if bpp not in (24, 32):
        raise ValueError("只支持 24/32 bpp（收到 %d）" % bpp)
    bottom_up = h > 0
    h = abs(h)
    if w <= 0 or h <= 0:
        raise ValueError("宽高非法")
    stride = ((w * bpp + 31) // 32) * 4
    rows = []
    for r in range(h):
        start = pixel_off + r * stride
        rows.append(data[start:start + stride])
    if bottom_up:
        rows.reverse()
    return w, h, bpp, rows


def extract(data: bytes, w, h, bpp, rows, channel: str, bit: int):
    chans = "bgra"[:bpp // 8]
    want = list(chans) if channel in ("all", "") else [channel]
    for c in want:
        if c not in chans:
            raise ValueError("通道 %s 不存在（%d bpp 只有 %s）" % (c, bpp, chans))
    step = bpp // 8
    bits = []
    for row in rows:
        for x in range(w):
            pix = row[x * step:(x + 1) * step]
            for c in want:
                bits.append((pix[chans.index(c)] >> bit) & 1)
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        v = 0
        for b in bits[i:i + 8]:
            v = (v << 1) | b
        out.append(v)
    return bytes(out), len(bits)


def main():
    ap = argparse.ArgumentParser(description="BMP 像素 LSB 隐写抽取（通道 b/g/r/a/all，位 0..7，MSB-first 拼字节）",
                                 epilog="示例: bmp_lsb.py --file chal.bmp --channel b --max-bytes 64 --json")
    ap.add_argument("--file", required=True, help="无压缩 24/32bpp BMP 文件")
    ap.add_argument("--channel", default="all", choices=["all", "b", "g", "r", "a"], help="取哪些通道的位（默认 all）")
    ap.add_argument("--bit", type=int, default=0, help="取第几位（0=最低位，默认 0）")
    ap.add_argument("--max-bytes", type=int, default=256, help="最多输出多少字节（默认 256）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    if not 0 <= a.bit <= 7:
        return fail("--bit 要在 0..7", 2)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
        w, h, bpp, rows = load_bmp(data)
        raw, total_bits = extract(data, w, h, bpp, rows, a.channel, a.bit)
    except Exception as e:
        return fail("解析失败: %s" % e)
    raw = raw[:max(1, a.max_bytes)]
    txt = raw.decode("latin-1")
    printable = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in txt)
    log = ["[BMP LSB] %dx%d %dbpp 通道=%s bit=%d → 可用位 %d（%d 字节），输出前 %d 字节" % (w, h, bpp, a.channel, a.bit, total_bits, len(raw), len(raw))]
    log.append("  ascii: " + printable[:400])
    log.append("  hex:   " + raw[:96].hex())
    payload = {"ok": True, "width": w, "height": h, "bpp": bpp, "channel": a.channel, "bit": a.bit,
               "total_bits": total_bits, "length": len(raw), "hex": raw.hex(), "ascii": printable,
               "text": txt if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt) else None}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())