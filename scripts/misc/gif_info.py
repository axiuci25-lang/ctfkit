#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gif_info.py — GIF 结构解析：帧数 / 注释扩展 / 应用块（NETSCAPE 循环）/ 帧延迟（CTFkit · Misc 原创 · 第 20 轮）

GIF 是块结构（GIF87a/89a）：逻辑屏幕描述符（画布宽高 + 全局调色板）之后是若干块：
  0x21 0xF9 图形控制扩展（帧延迟/透明色）、0x21 0xFE 注释扩展（常藏 flag）、0x21 0xFF 应用扩展（NETSCAPE2.0 循环次数）、
  0x2C 图像描述符（一帧）、0x3B 结束。逐块遍历输出帧数、注释原文、循环次数、每帧延迟。

用法示例：
    python scripts/misc/gif_info.py --file chal.gif
    python scripts/misc/gif_info.py --file chal.gif --json
"""
import argparse
import json
import os
import struct
import sys


def skip_subblocks(data: bytes, off: int):
    subs = []
    while off < len(data):
        n = data[off]
        off += 1
        if n == 0:
            break
        subs.append(data[off:off + n])
        off += n
    return subs, off


def parse_gif(data: bytes):
    if len(data) < 13 or data[:6] not in (b"GIF87a", b"GIF89a"):
        raise ValueError("不是 GIF 文件（头应为 GIF87a/GIF89a）")
    ver = data[:6].decode()
    w, h, packed = struct.unpack("<HHB", data[6:11])
    gct = (packed & 0x80) != 0
    gct_colors = 2 ** ((packed & 0x07) + 1) if gct else 0
    off = 13 + (3 * gct_colors if gct else 0)
    frames, comments, apps, delays, trans = 0, [], [], [], 0
    loop = None
    while off < len(data):
        b = data[off]
        if b == 0x3B:
            break
        if b == 0x21 and off + 2 <= len(data):
            label = data[off + 1]
            off += 2
            if label == 0xF9:
                subs, off = skip_subblocks(data, off)
                if subs and len(subs[0]) >= 4:
                    delays.append(struct.unpack("<H", subs[0][1:3])[0])
                    if subs[0][3] != 0:
                        trans += 1
            elif label == 0xFE:
                subs, off = skip_subblocks(data, off)
                comments.append(b"".join(subs).decode("utf-8", "replace"))
            elif label == 0xFF:
                subs, off = skip_subblocks(data, off)
                if subs:
                    app = subs[0].decode("latin-1", "replace")
                    apps.append(app)
                    if app.startswith("NETSCAPE") and len(subs) >= 2 and len(subs[1]) >= 3 and subs[1][0] == 1:
                        loop = struct.unpack("<H", subs[1][1:3])[0]
            else:
                _subs, off = skip_subblocks(data, off)
        elif b == 0x2C and off + 10 <= len(data):
            fw, fh, fpacked = struct.unpack("<HHB", data[off + 5:off + 10])
            off += 10
            if fpacked & 0x80:
                off += 3 * (2 ** ((fpacked & 0x07) + 1))
            off += 1  # LZW minimum code size
            _subs, off = skip_subblocks(data, off)
            frames += 1
        else:
            break
    return {"version": ver, "width": w, "height": h, "has_global_palette": gct, "global_palette_colors": gct_colors,
            "frames": frames, "comments": comments, "applications": apps, "loop": loop,
            "frame_delays_cs": delays, "transparent_frames": trans}


def main():
    ap = argparse.ArgumentParser(description="GIF 结构解析：帧数 / 注释扩展 / 应用块（NETSCAPE 循环）/ 帧延迟",
                                 epilog="示例: gif_info.py --file chal.gif --json")
    ap.add_argument("--file", required=True, help="GIF 文件")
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
        r = parse_gif(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    log = ["[GIF 解析] %s 画布 %dx%d 全局调色板=%s(%d 色) 帧数=%d" % (
        r["version"], r["width"], r["height"], "有" if r["has_global_palette"] else "无", r["global_palette_colors"], r["frames"])]
    if r["loop"] is not None:
        log.append("  NETSCAPE 循环次数=%d" % r["loop"])
    if r["frame_delays_cs"]:
        log.append("  帧延迟(1/100s): %s" % r["frame_delays_cs"][:30])
    for c in r["comments"]:
        log.append("  注释: %s" % c[:300])
    if not r["comments"]:
        log.append("  （没有注释扩展）")
    payload = {"ok": True}
    payload.update(r)
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())