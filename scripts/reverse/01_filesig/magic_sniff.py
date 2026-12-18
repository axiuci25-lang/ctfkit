#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""magic_sniff.py -- 按魔数(文件头固定字节)识别文件真实类型,无视扩展名。

用法:
    python magic_sniff.py 样本.bin
    python magic_sniff.py 样本.bin --explain     # 额外打印前 64 字节十六进制
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import sys

# (偏移, 十六进制魔数, 类型名, 常见扩展名, 备注)
SIGS = [
    (0, "4D5A", "PE / DOS 可执行", ".exe .dll .sys", "Windows 可执行(MZ 头)"),
    (0, "7F454C46", "ELF 可执行", "", "Linux/Android 可执行或 .so"),
    (0, "CAFEBABE", "Java class", ".class", "Java 字节码"),
    (4, "66747970", "ISOBMFF / MP4 家族", ".mp4 .mov .m4a .heic", "偏移 4 处是 'ftyp'"),
    (0, "504B0304", "ZIP 容器", ".zip .jar .apk .docx .xlsx", "所有 OOXML 都是 ZIP"),
    (0, "526172211A0700", "RAR v4 压缩包", ".rar", "RAR 4.x"),
    (0, "526172211A070100", "RAR v5 压缩包", ".rar", "RAR 5.x"),
    (0, "377ABCAF271C", "7z 压缩包", ".7z", "7-Zip"),
    (0, "1F8B08", "gzip", ".gz .tgz", "gzip 压缩流"),
    (0, "425A68", "bzip2", ".bz2", "bzip2"),
    (0, "FD377A585A00", "xz", ".xz", "xz"),
    (0, "28B52FFD", "zstd", ".zst", "zstd"),
    (0, "89504E470D0A1A0A", "PNG 图片", ".png", "PNG"),
    (0, "FFD8FF", "JPEG 图片", ".jpg .jpeg", "JPEG"),
    (0, "47494638", "GIF 图片", ".gif", "GIF"),
    (0, "424D", "BMP 图片", ".bmp", "BMP"),
    (0, "49492A00", "TIFF(小端)", ".tif .tiff", "TIFF Intel"),
    (0, "4D4D002A", "TIFF(大端)", ".tif .tiff", "TIFF Motorola"),
    (0, "52494646", "RIFF 容器", ".wav .avi .webp", "偏移 8 的四字节是子类型"),
    (0, "664C6143", "FLAC 音频", ".flac", "FLAC"),
    (0, "4F676753", "OGG 音频", ".ogg .opus", "Ogg"),
    (0, "494433", "MP3(ID3v2 标签)", ".mp3", "带 ID3 标签的 MP3"),
    (0, "000001BA", "MPEG-PS", ".mpg .vob", "MPEG 节目流"),
    (0, "25504446", "PDF", ".pdf", "PDF 文档"),
    (0, "D0CF11E0A1B11AE1", "OLE2 复合文档", ".doc .xls .ppt .msi", "老版 Office / MSI"),
    (0, "4D534346", "CAB 压缩包", ".cab", "Windows Cabinet"),
    (0, "213C617263683E", "ar 归档 / deb", ".a .deb", "Unix ar"),
    (0, "1A45DFA3", "Matroska / WebM", ".mkv .webm", "EBML 头"),
    (0, "4C0000000114020000000000C000000000000046", "Windows 快捷方式", ".lnk", "Shell Link"),
    (0, "0000000C6A502020", "JPEG2000", ".jp2", "JP2 签名盒"),
]


def sniff(head, name):
    """返回 (类型名, 扩展名, 备注); 认不出返回 None。"""
    for off, hexmagic, typ, ext, note in SIGS:
        m = bytes.fromhex(hexmagic)
        if head[off:off + len(m)] == m:
            # RIFF 家族细分:看偏移 8 的四字节
            if typ.startswith("RIFF"):
                sub = head[8:12]
                for k, v in ((b"WAVE", "WAV"), (b"AVI ", "AVI"), (b"WEBP", "WebP"),
                             (b"RMID", "MIDI")):
                    if sub == k:
                        typ = "RIFF 容器(" + v + ")"
            return typ, ext, note
    # 没命中魔数,猜是不是纯文本
    if not head:
        return None
    printable = sum(1 for c in head if 9 <= c <= 13 or 32 <= c <= 126)
    if printable / len(head) > 0.9:
        return "纯文本(无已知魔数)", ".txt", "可能被截断过文件头或本身就是文本"
    return None


def hexdump(data, base=0, width=16):
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hexpart = " ".join("%02x" % c for c in chunk)
        asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        print("%08x  %-*s  |%s|" % (base + i, width * 3, hexpart, asc))


def main():
    if len(sys.argv) < 2:
        print("用法: python magic_sniff.py <文件> [--explain]")
        return
    path = sys.argv[1]
    data = open(path, "rb").read()
    head = data[:64]
    r = sniff(head, path)
    print("文件    :", path)
    print("大小    :", len(data), "字节")
    print("前16字节:", data[:16].hex(" "))
    if r is None:
        print("判定    : 未命中任何已知魔数")
        print("建议    : 可能是**加密/加密过的代码**,或偏移不标准;用 --explain 看头字节")
    else:
        typ, ext, note = r
        print("判定    :", typ)
        print("扩展名  :", ext)
        print("说明    :", note)
    if "--explain" in sys.argv:
        print("\n--- 前 64 字节 ---")
        hexdump(head)


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
