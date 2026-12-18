#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fileheader_dump.py -- 像 HxD 一样看文件的十六进制,并解释已知结构字段。

用法:
    python fileheader_dump.py 样本.bin
    python fileheader_dump.py 样本.bin -n 512     # 只看前 512 字节
    python fileheader_dump.py 样本.bin -o 1024 -n 256   # 从 1024 开始
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import sys

# 常见的"整数出现在这个偏移上"的可能含义(仅对已知格式给提示)
NOTES = {
    0x3C: ("PE: e_lfanew = PE 头在文件里的偏移", 4),
    0x08: ("ZIP: 压缩方法/标志位一带", 4),
}


def parse_args(argv):
    path, off, n = None, 0, 256
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "-n" and i + 1 < len(argv):
            n = int(argv[i + 1], 0); i += 2
        elif a == "-o" and i + 1 < len(argv):
            off = int(argv[i + 1], 0); i += 2
        else:
            path = a; i += 1
    return path, off, n


def hexdump(data, base=0, width=16):
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hexpart = " ".join("%02x" % c for c in chunk)
        asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        print("%08x  %-*s  |%s|" % (base + i, width * 3, hexpart, asc))


def u16(b, o):
    return int.from_bytes(b[o:o + 2], "little")


def u32(b, o):
    return int.from_bytes(b[o:o + 4], "little")


def annotate(head):
    """对前 64 字节做一点'外行也能看懂'的注解。"""
    print("\n--- 结构注解 ---")
    if head[:2] == b"MZ" and len(head) > 0x40:
        print("偏移 0x00 : 'MZ' -> 这是 DOS/PE 文件的标志")
        e = u32(head, 0x3C)
        print("偏移 0x3C : e_lfanew = 0x%X -> PE 头从这里开始" % e)
    elif head[:4] == b"\x7fELF":
        cls = head[4]
        order = head[5]
        print("偏移 0x04 : EI_CLASS = %d -> %s" % (cls, "64 位" if cls == 2 else "32 位"))
        print("偏移 0x05 : EI_DATA  = %d -> %s" % (order, "小端" if order == 1 else "大端"))
    elif head[:4] == b"PK\x03\x04":
        print("偏移 0x00 : 'PK\\x03\\x04' -> ZIP,后面是压缩包结构")
    elif head[:8] == b"\x89PNG\r\n\x1a\n":
        print("偏移 0x00 : PNG 魔数,偏移 0x08 起是第一个 chunk 长度")
    else:
        print("没有匹配到已知结构,只做原始十六进制输出")


def main():
    path, off, n = parse_args(sys.argv)
    if not path:
        print("用法: python fileheader_dump.py <文件> [-o 起始偏移] [-n 字节数]")
        return
    data = open(path, "rb").read()
    print("文件:", path, " 总大小:", len(data))
    print("窗口: 0x%X 起, 共 %d 字节\n" % (off, n))
    hexdump(data[off:off + n], base=off)
    annotate(data[:0x40])


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
