#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mp3_id3.py — MP3 标签解析：ID3v2 帧（TIT2/TPE1/TALB/COMM/TXXX）+ ID3v1 尾部 + 首个帧同步偏移（CTFkit · Misc 原创 · 第 20 轮）

音频隐写题先看标签：ID3v2 在文件头（`ID3` + 版本 + synchsafe 大小 + 若干帧），ID3v1 在最后 128 字节（`TAG` 开头）。
本工具解析 ID3v2.3/2.4 文本帧（自动识别编码字节：latin1/utf-16/utf-16be/utf-8）与注释帧 COMM，再解析 ID3v1 字段，
并定位第一个 MPEG 帧头（0xFF 0xFB/F3/F2…）的偏移，方便判断文件头里有没有塞东西。

用法示例：
    python scripts/misc/mp3_id3.py --file song.mp3
    python scripts/misc/mp3_id3.py --file song.mp3 --json
"""
import argparse
import json
import os
import sys

TEXT_FRAMES = {"TIT2": "title", "TPE1": "artist", "TALB": "album", "TCON": "genre", "TRCK": "track", "TYER": "year", "TXXX": "user", "COMM": "comment"}


def synchsafe(b: bytes) -> int:
    return (b[0] << 21) | (b[1] << 14) | (b[2] << 7) | b[3]


def decode_text(raw: bytes) -> str:
    if not raw:
        return ""
    enc, body = raw[0], raw[1:]
    if enc == 0:
        return body.split(b"\x00")[0].decode("latin-1", "replace")
    if enc == 1:
        return body.decode("utf-16", "replace").split("\x00")[0]
    if enc == 2:
        return body.decode("utf-16-be", "replace").split("\x00")[0]
    return body.split(b"\x00")[0].decode("utf-8", "replace")


def parse_id3v2(data: bytes):
    if len(data) < 10 or data[:3] != b"ID3":
        return None
    ver = data[3]
    flags = data[5]
    size = synchsafe(data[6:10])
    end = min(len(data), 10 + size)
    off = 10
    if flags & 0x40 and ver >= 3 and off + 4 <= end:  # extended header
        off += synchsafe(data[off:off + 4])
    frames = []
    while off + 10 <= end:
        fid = data[off:off + 4]
        if fid[:1] == b"\x00":
            break
        fsize = synchsafe(data[off + 4:off + 8]) if ver >= 4 else int.from_bytes(data[off + 4:off + 8], "big")
        if fsize <= 0 or off + 10 + fsize > end:
            break
        raw = data[off + 10:off + 10 + fsize]
        name = fid.decode("latin-1", "replace")
        frames.append({"id": name, "field": TEXT_FRAMES.get(name, ""), "size": fsize, "text": decode_text(raw)})
        off += 10 + fsize
    return {"version": "2.%d" % ver, "size": size, "frames": frames}


def parse_id3v1(data: bytes):
    if len(data) < 128 or data[-128:-125] != b"TAG":
        return None
    t = data[-128:]
    dec = lambda b: b.rstrip(b"\x00 ").decode("latin-1", "replace")
    return {"title": dec(t[3:33]), "artist": dec(t[33:63]), "album": dec(t[63:93]), "year": dec(t[93:97]), "comment": dec(t[97:127])}


def find_frame_sync(data: bytes, start: int):
    for i in range(start, len(data) - 1):
        if data[i] == 0xFF and (data[i + 1] & 0xE0) == 0xE0 and (data[i + 1] & 0x06) != 0:
            return i
    return -1


def main():
    ap = argparse.ArgumentParser(description="MP3 标签解析：ID3v2 帧 + ID3v1 + 首个 MPEG 帧同步偏移",
                                 epilog="示例: mp3_id3.py --file song.mp3 --json")
    ap.add_argument("--file", required=True, help="MP3 文件")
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
        v2 = parse_id3v2(data)
        v1 = parse_id3v1(data)
        start = (10 + v2["size"]) if v2 else 0
        sync = find_frame_sync(data, start)
    except Exception as e:
        return fail("解析失败: %s" % e)
    if v2 is None and v1 is None:
        return fail("没找到 ID3v2 头（ID3）也没找到 ID3v1 尾（TAG），可能不是 MP3")
    log = ["[MP3 标签]"]
    if v2:
        log.append("  ID3v2.%s 大小 %d 字节，%d 帧" % (v2["version"].split(".")[1], v2["size"], len(v2["frames"])))
        for fr in v2["frames"][:30]:
            log.append("    %-5s %-9s = %s" % (fr["id"], fr["field"] or "-", fr["text"][:160]))
    if v1:
        log.append("  ID3v1: title=%r artist=%r album=%r year=%r comment=%r" % (v1["title"], v1["artist"], v1["album"], v1["year"], v1["comment"]))
    log.append("  首个 MPEG 帧同步偏移: %s" % (("0x%x" % sync) if sync >= 0 else "未找到"))
    payload = {"ok": True, "id3v2": v2, "id3v1": v1, "first_frame_offset": sync if sync >= 0 else None}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())