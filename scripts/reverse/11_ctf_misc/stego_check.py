#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""stego_check.py —— 图片/文件隐写快速体检。

不是"一键解密"，而是"先排除"：把九成常见藏法一次查完，
查完就知道该往哪个方向使劲。

检查项：
  1) 结构：PNG 全部 chunk 的 CRC 是否正确、IEND 之后有没有追加数据；
  2) 文本：tEXt / iTXt / zTXt / JPEG COM 段里有没有可读内容；
  3) 尾附：文件尾是不是还挂着 zip / rar / 7z / gzip 魔数（最经典的藏法）；
  4) LSB：把最低位抽出来看可打印率，像文本就直接导出；
  5) 建议：给出下一步顺序，避免瞎试。

示例：
  python stego_check.py pic.png
  python stego_check.py pic.jpg --lsb-dump lsb.bin
"""
import binascii
import os
import struct
import sys
import zlib

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


PNG_SIG = b"\x89PNG\r\n\x1a\n"
ARCH_MAGIC = {
    b"PK\x03\x04": "zip",
    b"PK\x05\x06": "zip(空档)",
    b"Rar!\x1a\x07": "rar",
    b"7z\xbc\xaf\x27\x1c": "7z",
    b"\x1f\x8b\x08": "gzip",
    b"BZh": "bzip2",
    b"\xfd7zXZ\x00": "xz",
    b"ustar": "tar",
}


def check_tail(data, start):
    """从 start 之后找压缩包魔数（文件尾追加数据）。"""
    found = []
    limit = len(data) - 3
    for i in range(start, limit):
        for magic, name in ARCH_MAGIC.items():
            if data[i:i + len(magic)] == magic:
                found.append((i, name))
    return found


def png_chunks(data):
    """逐个解析 PNG chunk，返回 (chunk 列表, IEND 结束偏移)。"""
    out = []
    p = 8
    n = len(data)
    while p + 8 <= n:
        ln = struct.unpack(">I", data[p:p + 4])[0]
        typ = data[p + 4:p + 8]
        body = data[p + 8:p + 8 + ln]
        crc_field = data[p + 8 + ln:p + 12 + ln]
        ok = None
        if len(crc_field) == 4:
            calc = zlib.crc32(typ + body) & 0xFFFFFFFF
            ok = (calc == struct.unpack(">I", crc_field)[0])
        out.append((typ.decode("latin-1"), p, ln, ok))
        if typ == b"IEND":
            return out, p + 12
        p += 12 + ln
    return out, n


def lsb_probe(pix):
    """抽最低位拼字节，返回 (可打印率, 字节)。"""
    out = bytearray()
    for i in range(0, len(pix) - 7, 8):
        b = 0
        for k in range(8):
            b = (b << 1) | (pix[i + k] & 1)
        out.append(b)
    if not out:
        return 0.0, b""
    pr = sum(1 for c in out if 32 <= c < 127 or c in (9, 10, 13)) / float(len(out))
    return pr, bytes(out)


def main():
    if len(sys.argv) < 2:
        print("用法: python stego_check.py <文件> [--lsb-dump out.bin]")
        return
    path = sys.argv[1]
    data = open(path, "rb").read()
    print("[*] %s  %d 字节" % (path, len(data)))

    if data[:8] == PNG_SIG:
        chunks, endp = png_chunks(data)
        bad = [c for c in chunks if c[3] is False]
        print("\n[PNG] chunk 数 %d，CRC 错误 %d" % (len(chunks), len(bad)))
        for c in bad[:10]:
            print("    CRC 错: %s @0x%x len=%d" % (c[0], c[1], c[2]))
        print("    IEND 结束于 0x%x，文件长 %d，尾随 %d 字节"
              % (endp, len(data), len(data) - endp))
        for typ, off, ln, _ in chunks:
            if typ in ("tEXt", "iTXt", "zTXt"):
                body = data[off + 8:off + 8 + ln]
                txt = body
                if typ == "zTXt":
                    try:
                        txt = zlib.decompress(body[body.find(b"\x00", 1) + 1:])
                    except Exception:
                        txt = body
                print("    [文本块 %s @0x%x] %s"
                      % (typ, off, txt.decode("utf-8", "replace")[:200]))
        tail = check_tail(data, endp)
        if tail:
            print("    [!] IEND 之后挂着压缩包: %s" % [(hex(o), n) for o, n in tail[:5]])
    elif data[:2] == b"\xff\xd8":
        eoi = data.rfind(b"\xff\xd9")
        start = eoi + 2 if eoi > 0 else 0
        print("\n[JPEG] EOI 在 0x%x，文件长 %d，尾随 %d 字节"
              % (eoi, len(data), len(data) - start))
        p = 2
        while p + 4 < len(data) and data[p] == 0xFF:
            m = data[p + 1]
            if m in (0xD8, 0xD9) or 0xD0 <= m <= 0xD7:
                p += 2
                continue
            ln = struct.unpack(">H", data[p + 2:p + 4])[0]
            if m == 0xFE:
                print("    [COM 注释] %s"
                      % data[p + 4:p + 2 + ln].decode("utf-8", "replace")[:200])
            if m == 0xDA:
                break
            p += 2 + ln
        tail = check_tail(data, start)
        if tail:
            print("    [!] EOI 之后挂着压缩包: %s" % [(hex(o), n) for o, n in tail[:5]])
    else:
        print("\n[!] 不是 PNG/JPEG，只按通用规则查尾附数据")

    tail = check_tail(data, 0)
    if tail:
        print("\n[尾附] 全文发现压缩包魔数 %d 处：" % len(tail))
        for off, name in tail[:10]:
            print("    0x%x  %s" % (off, name))
        print("    试: dd if=文件 bs=1 skip=<偏移> of=part.bin  （或用 binwalk -e）")

    pr, bits = lsb_probe(data)
    print("\n[LSB] 全文件最低位拼字节：%d 字节，可打印率 %.1f%%" % (len(bits), pr * 100))
    if pr > 0.85:
        print("    [!] 可打印率很高，很可能藏着文本，导出看看")
    if "--lsb-dump" in sys.argv:
        out = sys.argv[sys.argv.index("--lsb-dump") + 1]
        open(out, "wb").write(bits)
        print("    [+] 已导出 %s" % out)

    print("\n[建议顺序] 1 尾附数据 -> 2 文本块/注释 -> 3 LSB -> 4 CRC/调色板异常 -> 5 视觉差异图")


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
