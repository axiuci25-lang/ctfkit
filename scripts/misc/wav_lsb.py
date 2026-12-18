#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wav_lsb.py — WAV 解析 + 音频 LSB 隐写提取（CTFkit · Misc 扩展原创）

  info      RIFF/WAVE 块解析：fmt（格式/声道/采样率/位深）、data 大小与时长、data 之后的附加块/尾巴
  extract   取每个采样的最低 --bits 位，拼成字节流（MSB 优先）；打印可读文本 + hex，并搜 flag{...}
            （8/16/24/32-bit PCM；多声道按采样顺序取全部声道；--skip-samples 可跳过开头若干采样）

用法示例：
    python scripts/misc/wav_lsb.py --file secret.wav --action info
    python scripts/misc/wav_lsb.py --file secret.wav --action extract --bits 1
"""
import argparse
import json
import re
import struct
import sys

FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,16}\{[^}\r\n]{1,200}\}")


def parse_wav(data: bytes):
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise ValueError("不是 WAV（缺 RIFF/WAVE 头）")
    pos = 12
    fmt = None
    data_off = data_len = None
    chunks = []
    while pos + 8 <= len(data):
        cid = data[pos:pos + 4]
        size = struct.unpack_from("<I", data, pos + 4)[0]
        body = data[pos + 8:pos + 8 + size]
        chunks.append({"id": cid.decode("latin-1"), "size": size, "offset": pos})
        if cid == b"fmt " and len(body) >= 16:
            tag, ch, rate, _br, align, bits = struct.unpack_from("<HHIIHH", body, 0)
            fmt = {"format_tag": tag, "channels": ch, "sample_rate": rate, "block_align": align, "bits": bits}
        elif cid == b"data":
            data_off, data_len = pos + 8, size
        pos += 8 + size + (size & 1)
    if fmt is None or data_off is None:
        raise ValueError("缺 fmt 或 data 块")
    tail = data[data_off + data_len:]
    return fmt, data_off, data_len, tail, chunks


def sample_low_bytes(data: bytes, data_off: int, data_len: int, fmt: dict):
    """返回每个采样最低字节的列表（8/16/24/32-bit 通用：低位字节在块内第一个字节）。"""
    step = max(1, fmt["bits"] // 8)
    body = data[data_off:data_off + data_len]
    if fmt["bits"] == 8:
        return list(body)  # 8-bit WAV 无符号，整字节即采样
    return [body[i] for i in range(0, len(body) - step + 1, step)]


def main():
    ap = argparse.ArgumentParser(description="WAV 解析 + 音频 LSB 隐写提取（每采样取低 N 位拼字节）",
                                 epilog="示例: wav_lsb.py --file secret.wav --action extract --bits 1")
    ap.add_argument("--file", required=True)
    ap.add_argument("--action", choices=["info", "extract"], default="info")
    ap.add_argument("--bits", type=int, default=1, help="extract：每个采样取最低几位（1..8，默认 1）")
    ap.add_argument("--skip-samples", type=int, default=0, help="extract：开头跳过多少个采样")
    ap.add_argument("--max-bytes", type=int, default=800, help="extract：最多解出多少字节（默认 800）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        data = open(a.file, "rb").read()
        fmt, doff, dlen, tail, chunks = parse_wav(data)
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False) if a.json else "[!] %s" % e)
        return 2

    if a.action == "info":
        dur = dlen / (fmt["sample_rate"] * fmt["channels"] * (fmt["bits"] // 8)) if fmt["sample_rate"] else 0
        lines = ["[文件] %s（%d 字节）" % (a.file, len(data)),
                 "[格式] %s bit，%d 声道，%d Hz，code=0x%X，block_align=%d" % (fmt["bits"], fmt["channels"], fmt["sample_rate"], fmt["format_tag"], fmt["block_align"]),
                 "[data 块] 偏移 %d，%d 字节，时长 %.3f 秒" % (doff, dlen, dur),
                 "[块列表] " + ", ".join("%s(%d)" % (c["id"].strip(), c["size"]) for c in chunks)]
        if tail:
            lines.append("[data 之后的尾巴] %d 字节：%r" % (len(tail), tail[:120]))
        payload = {"ok": True, "file": a.file, "fmt": fmt, "data_offset": doff, "data_size": dlen, "duration_sec": round(dur, 3),
                   "chunks": chunks, "tail_len": len(tail), "tail_hex": tail[:256].hex()}
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
        return 0

    if not 1 <= a.bits <= 8:
        print(json.dumps({"ok": False, "error": "--bits 需在 1..8"}, ensure_ascii=False) if a.json else "[!] --bits 需在 1..8")
        return 2
    lows = sample_low_bytes(data, doff, dlen, fmt)
    lows = lows[a.skip_samples:]
    # 每个采样取最低 bits 位（先取第 0 位再第 1 位…，MSB 优先拼字节）
    bits = []
    for v in lows:
        for b in range(a.bits):
            bits.append((v >> b) & 1)
            if len(bits) >= a.max_bytes * 8:
                break
        if len(bits) >= a.max_bytes * 8:
            break
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        out.append(byte)
    txt = out.decode("utf-8", "replace")
    printable = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in txt[:200])
    flags = FLAG_RE.findall(txt)
    lines = ["[提取] 采样 %d 个 → %d bit → %d 字节（每采样取 %d 位）" % (len(lows), len(bits), len(out), a.bits),
             "[可读预览] %s" % printable,
             "[hex 前 64 字节] %s" % out[:64].hex()]
    if flags:
        lines.append("[发现 flag] " + ", ".join(flags[:5]))
    payload = {"ok": True, "action": "extract", "bits": a.bits, "bytes": len(out), "preview": printable, "hex_head": out[:64].hex(), "flags": flags}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())