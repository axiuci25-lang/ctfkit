#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""stego_bits.py — 按位抽取（位平面）通用小工具（CTFkit · Misc 扩展原创）

  bits    取每个字节的第 --bit 位（0=最低位），从 --offset 开始按 MSB 优先拼成字节流（--invert 取反）
  plane   统计 8 个位平面里 1 的占比（异常偏 0/1 或恰好 50% 的平面往往是隐藏数据/压缩数据）

用法示例：
    python scripts/misc/stego_bits.py --file secret.bin --mode bits --bit 0
    python scripts/misc/stego_bits.py --file secret.bin --mode plane
"""
import argparse
import json
import re
import sys

FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,16}\{[^}\r\n]{1,200}\}")


def main():
    ap = argparse.ArgumentParser(description="按位抽取（位平面）小工具：取第 N 位拼字节 / 统计 8 个位平面比例",
                                 epilog="示例: stego_bits.py --file secret.bin --mode bits --bit 0")
    ap.add_argument("--file", required=True)
    ap.add_argument("--mode", choices=["bits", "plane"], default="bits")
    ap.add_argument("--bit", type=int, default=0, help="bits 模式：取第几位（0=LSB … 7=MSB）")
    ap.add_argument("--offset", type=int, default=0, help="bits 模式：从文件第几字节开始（默认 0）")
    ap.add_argument("--max-bytes", type=int, default=400, help="bits 模式：最多输出多少字节")
    ap.add_argument("--invert", action="store_true", help="bits 模式：位取反")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        data = open(a.file, "rb").read()
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False) if a.json else "[!] 读文件失败: %s" % e)
        return 2

    if a.mode == "plane":
        total = len(data) or 1
        ratios = []
        for b in range(8):
            ones = sum((x >> b) & 1 for x in data)
            ratios.append(round(ones / total, 4))
        lines = ["[位平面 1 的占比]（文件 %d 字节）" % len(data)]
        for b in range(7, -1, -1):
            bar = "#" * int(ratios[b] * 30)
            lines.append("  bit %d  %.3f  %s" % (b, ratios[b], bar))
        payload = {"ok": True, "mode": "plane", "bytes": len(data), "ratios_lsb_first": ratios}
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
        return 0

    if not 0 <= a.bit <= 7:
        print(json.dumps({"ok": False, "error": "--bit 需在 0..7"}, ensure_ascii=False) if a.json else "[!] --bit 需在 0..7")
        return 2
    src = data[a.offset:]
    bits = [(((x >> a.bit) & 1) ^ (1 if a.invert else 0)) for x in src[:a.max_bytes * 8]]
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        out.append(byte)
    txt = out.decode("utf-8", "replace")
    preview = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in txt[:240])
    flags = FLAG_RE.findall(txt)
    lines = ["[按位抽取] 第 %d 位%s，从偏移 %d 起 → %d 字节" % (a.bit, "（取反）" if a.invert else "", a.offset, len(out)),
             "[可读预览] %s" % preview,
             "[hex 前 64 字节] %s" % out[:64].hex()]
    if flags:
        lines.append("[发现 flag] " + ", ".join(flags[:5]))
    payload = {"ok": True, "mode": "bits", "bit": a.bit, "offset": a.offset, "bytes": len(out), "preview": preview, "hex_head": out[:64].hex(), "flags": flags}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())