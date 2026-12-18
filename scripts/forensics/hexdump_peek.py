#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hexdump_peek.py — 带偏移的 hexdump 查看（偏移 | 十六进制 | ASCII）（CTFkit · 取证 forensics 原创 · 第 17 轮）

看任意文件某一段的原始字节：--offset 起始偏移（支持 0x 十六进制）、--length 长度、--width 每行字节数。
每行输出「8 位十六进制偏移 | 十六进制字节 | ASCII」，末尾给总大小/是否到 EOF 与这一段的小结（可打印占比、是否含 flag 形态）。

用法示例：
    python scripts/forensics/hexdump_peek.py --file dump.bin --offset 0x40 --length 128
    python scripts/forensics/hexdump_peek.py --file flag.png --length 64 --json
"""
import argparse
import json
import os
import re
import sys

FLAG_RE = re.compile(rb"(?:flag|ctf|nctf|nssctf|iscc)\{[^}\r\n]{1,200}\}", re.I)


def main():
    ap = argparse.ArgumentParser(description="hexdump 查看：偏移 | 十六进制 | ASCII（支持 --offset/--length/--width）",
                                 epilog="示例: hexdump_peek.py --file dump.bin --offset 0x40 --length 128 --json")
    ap.add_argument("--file", required=True, help="要查看的文件")
    ap.add_argument("--offset", default="0", help="起始偏移（十进制或 0x 十六进制）")
    ap.add_argument("--length", type=int, default=256, help="读取字节数（默认 256）")
    ap.add_argument("--width", type=int, default=16, help="每行字节数（默认 16）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        off = int(a.offset, 0)
    except ValueError:
        return fail("--offset 要是数字（十进制或 0x 十六进制）", 2)
    if off < 0 or a.length <= 0 or a.width <= 0:
        return fail("--offset/--length/--width 必须为正", 2)
    try:
        size = os.path.getsize(a.file)
        with open(a.file, "rb") as f:
            f.seek(off)
            data = f.read(a.length)
    except OSError as e:
        return fail("读取失败: %s" % e)
    lines = []
    for i in range(0, len(data), a.width):
        chunk = data[i:i + a.width]
        hexs = " ".join("%02x" % b for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append("%08x  %-*s  |%s|" % (off + i, a.width * 3 - 1, hexs, asc))
    hits = [m.group(0).decode("utf-8", "replace") for m in FLAG_RE.finditer(data)]
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    log = ["[hexdump] %s | 文件 %d 字节 | 查看 offset=0x%x len=%d（%s）" % (
        os.path.basename(a.file), size, off, len(data), "到 EOF" if off + len(data) >= size else "未到 EOF")]
    log.extend(lines)
    log.append("  小结: 可打印占比 %.0f%%%s" % ((printable / len(data) * 100) if data else 0.0, (" | flag 形态: " + ", ".join(hits[:5])) if hits else ""))
    payload = {"ok": True, "file": a.file, "file_size": size, "offset": off, "length": len(data), "hex": data.hex(),
               "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in data), "eof": off + len(data) >= size,
               "printable_ratio": round(printable / len(data), 3) if data else 0.0, "flag_like": hits[:10], "lines": lines}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())