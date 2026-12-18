#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""morse_audio.py — 音频摩斯电码解码（WAV，短音=·，长音=−）（CTFkit · Misc 扩展原创）

流程：读 WAV（8/16-bit PCM）→ 5ms 一帧算平均振幅包络 → 阈值判 on/off → 分成长短段：
      最短的 on 段 = 点(dot)，≥2.5×dot = 划(dash)；off 间隙 ≥5×dot = 词间隔，≥1.5×dot = 字母间隔。
支持自动估计阈值/点长，也可 --threshold / --dot-ms 手动指定。

用法示例：
    python scripts/misc/morse_audio.py --file morse.wav
    python scripts/misc/morse_audio.py --file morse.wav --json
"""
import argparse
import json
import struct
import sys

MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", "-..-.": "/", "-....-": "-", ".--.-.": "@",
}


def read_wav_mono(path: str):
    data = open(path, "rb").read()
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise ValueError("不是 WAV（缺 RIFF/WAVE 头）")
    pos, fmt, doff, dlen = 12, None, None, None
    while pos + 8 <= len(data):
        cid = data[pos:pos + 4]
        size = struct.unpack_from("<I", data, pos + 4)[0]
        body = data[pos + 8:pos + 8 + size]
        if cid == b"fmt " and len(body) >= 16:
            tag, ch, rate, _br, align, bits = struct.unpack_from("<HHIIHH", body, 0)
            fmt = {"channels": ch, "rate": rate, "bits": bits}
        elif cid == b"data":
            doff, dlen = pos + 8, size
            break
        pos += 8 + size + (size & 1)
    if not fmt or doff is None:
        raise ValueError("缺 fmt 或 data 块")
    raw = data[doff:doff + dlen]
    ch, bits = fmt["channels"], fmt["bits"]
    samples = []
    if bits == 16:
        n = len(raw) // 2
        vals = struct.unpack_from("<%dh" % n, raw)
        if ch > 1:
            vals = vals[: (n // ch) * ch]
            vals = [sum(abs(v) for v in vals[i:i + ch]) / ch for i in range(0, len(vals), ch)]
        samples = [abs(v) for v in vals]
    elif bits == 8:
        vals = [v - 128 for v in raw]
        if ch > 1:
            vals = vals[: (len(vals) // ch) * ch]
            vals = [sum(abs(v) for v in vals[i:i + ch]) / ch for i in range(0, len(vals), ch)]
        samples = [abs(v) for v in vals]
    else:
        raise ValueError("只支持 8/16-bit PCM WAV（当前 %d-bit）" % bits)
    return fmt, samples


def decode(envelope, frame_ms, threshold, dot_ms):
    th = threshold if threshold > 0 else max(1e-9, 0.25 * max(envelope))
    states = [e >= th for e in envelope]
    runs = []
    cur, length = states[0] if states else False, 0
    for s in states:
        if s == cur:
            length += 1
        else:
            runs.append((cur, length))
            cur, length = s, 1
    if length:
        runs.append((cur, length))
    ons = [l for on, l in runs if on]
    if not ons:
        return "", "", []
    dot_frames = (dot_ms / frame_ms) if dot_ms > 0 else max(1, min(ons))
    parts, cur_code, text = [], "", []
    for on, l in runs:
        dur = l  # 以帧为单位
        if on:
            cur_code += "." if dur <= dot_frames * 1.5 else "-"
        else:
            if dur >= dot_frames * 5:
                if cur_code:
                    parts.append(cur_code)
                    cur_code = ""
                parts.append("/")
            elif dur >= dot_frames * 1.5:
                if cur_code:
                    parts.append(cur_code)
                    cur_code = ""
    if cur_code:
        parts.append(cur_code)
    morse = " ".join(parts)
    for tok in parts:
        if tok == "/":
            text.append(" ")
        else:
            text.append(MORSE.get(tok, "?"))
    return morse, "".join(text), runs


def main():
    ap = argparse.ArgumentParser(description="音频摩斯电码解码（WAV）：包络阈值 → 点/划 → 解码文本",
                                 epilog="示例: morse_audio.py --file morse.wav")
    ap.add_argument("--file", required=True, help="WAV 文件（8/16-bit PCM）")
    ap.add_argument("--threshold", type=float, default=0, help="振幅阈值（0=自动：最大值 25%%）")
    ap.add_argument("--dot-ms", type=float, default=0, help="点长毫秒（0=自动：最短 on 段）")
    ap.add_argument("--frame-ms", type=float, default=5, help="包络帧长毫秒（默认 5）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        fmt, samples = read_wav_mono(a.file)
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False) if a.json else "[!] %s" % e)
        return 2
    step = max(1, int(fmt["rate"] * a.frame_ms / 1000))
    env = [sum(samples[i:i + step]) / len(samples[i:i + step]) for i in range(0, len(samples), step) if samples[i:i + step]]
    if not env:
        print(json.dumps({"ok": False, "error": "音频为空"}, ensure_ascii=False) if a.json else "[!] 音频为空")
        return 1
    morse, text, runs = decode(env, a.frame_ms, a.threshold, a.dot_ms)
    lines = ["[文件] %s：%d Hz，%d 声道，%d-bit，%.2f 秒" % (a.file, fmt["rate"], fmt["channels"], fmt["bits"], len(samples) / fmt["rate"]),
             "[包络] %d 帧（每帧 %.1f ms），最大 %.1f" % (len(env), a.frame_ms, max(env)),
             "[摩斯串] %s" % (morse or "(空)"),
             "[解码] %s" % (text or "(解不出)")]
    payload = {"ok": True, "file": a.file, "morse": morse, "text": text, "runs": len(runs), "frames": len(env)}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())