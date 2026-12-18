#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""file_magic.py — 文件头识别（CTFkit · Misc 首批 5 个原创示范之一）

按文件头魔数识别真实类型（无视扩展名），并对比扩展名提示“改过后缀”。
只读文件开头 4KB，不执行、不解压任何内容。

用法示例：
    python scripts/misc/file_magic.py --file mystery.bin
    python scripts/misc/file_magic.py --file flag.jpg
    python scripts/misc/file_magic.py --file mystery.bin --json
"""
import argparse
import json
import os
import sys

# (魔数, 类型说明, 规范扩展名集合)
SIGS = [
    (b"\x89PNG\r\n\x1a\n", "PNG 图片", {"png"}),
    (b"\xff\xd8\xff", "JPEG 图片", {"jpg", "jpeg", "jpe"}),
    (b"GIF87a", "GIF 图片（87a）", {"gif"}),
    (b"GIF89a", "GIF 图片（89a）", {"gif"}),
    (b"%PDF-", "PDF 文档", {"pdf"}),
    (b"PK\x03\x04", "ZIP 压缩包（也可能是 docx/xlsx/pptx/jar/apk）", {"zip", "docx", "xlsx", "pptx", "jar", "apk", "odt"}),
    (b"PK\x05\x06", "ZIP 空归档", {"zip"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip 压缩包", {"7z"}),
    (b"Rar!\x1a\x07\x01\x00", "RAR 压缩包（v5）", {"rar"}),
    (b"Rar!\x1a\x07\x00", "RAR 压缩包（v4）", {"rar"}),
    (b"\x1f\x8b\x08", "GZIP 压缩", {"gz", "tgz"}),
    (b"BZh", "BZIP2 压缩", {"bz2"}),
    (b"\xfd7zXZ\x00", "XZ 压缩", {"xz"}),
    (b"\x7fELF", "ELF 可执行文件（Linux）", {"elf", "so", "o", "bin"}),
    (b"MZ", "PE 可执行文件（Windows exe/dll，MZ 头）", {"exe", "dll", "sys", "scr", "ocx"}),
    (b"\xca\xfe\xba\xbe", "Java class（CAFEBABE）或 Mach-O fat", {"class"}),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64 位（小端，macOS）", {"macho"}),
    (b"\xce\xfa\xed\xfe", "Mach-O 32 位（macOS）", {"macho"}),
    (b"SQLite format 3\x00", "SQLite 数据库", {"db", "sqlite", "sqlite3"}),
    (b"\xd4\xc3\xb2\xa1", "pcap 抓包（小端，微秒）", {"pcap", "cap"}),
    (b"\xa1\xb2\xc3\xd4", "pcap 抓包（大端，微秒）", {"pcap", "cap"}),
    (b"\x4d\x3c\xb2\xa1", "pcap 抓包（小端，纳秒）", {"pcap", "cap"}),
    (b"\xa1\xb2\x3c\x4d", "pcap 抓包（大端，纳秒）", {"pcap", "cap"}),
    (b"\x0a\x0d\x0d\x0a", "pcapng 抓包", {"pcapng", "pcap"}),
    (b"BM", "BMP 位图", {"bmp"}),
    (b"OggS", "OGG 媒体", {"ogg", "oga", "ogv"}),
    (b"ID3", "MP3（带 ID3 标签）", {"mp3"}),
    (b"\x00\x00\x01\x00", "ICO 图标", {"ico"}),
    (b"II*\x00", "TIFF 图片（小端）", {"tif", "tiff"}),
    (b"MM\x00*", "TIFF 图片（大端）", {"tif", "tiff"}),
    (b"\x00asm", "WebAssembly 模块", {"wasm"}),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows 快捷方式（.lnk）", {"lnk"}),
    (b"-----BEGIN", "PEM 文本（证书 / 私钥 / 公钥）", {"pem", "crt", "key", "cer"}),
    (b"#!/", "脚本文件（#! shebang）", {"sh", "py", "pl", "rb"}),
]


def sniff(data: bytes):
    """返回 [(类型说明, 规范扩展名集合, 命中偏移)]。支持 RIFF / ftyp 这类偏移型魔数。"""
    hits = []
    for magic, desc, exts in SIGS:
        if data.startswith(magic):
            hits.append((desc, exts, 0))
    if data.startswith(b"RIFF") and len(data) >= 12:
        sub = data[8:12]
        riff_map = {b"WAVE": ("WAV 音频（RIFF/WAVE）", {"wav"}), b"AVI ": ("AVI 视频（RIFF/AVI）", {"avi"}),
                    b"WEBP": ("WebP 图片（RIFF/WEBP）", {"webp"})}
        if sub in riff_map:
            hits.append((riff_map[sub][0], riff_map[sub][1], 0))
        else:
            hits.append(("RIFF 容器（未知子类型 %r）" % sub, {"riff"}, 0))
    if len(data) >= 12 and data[4:8] == b"ftyp":
        hits.append(("MP4/MOV 等 ISO-BMFF 媒体（ftyp 盒）", {"mp4", "m4a", "m4v", "mov", "3gp"}, 4))
    # 把具体类型排在泛化类型（ZIP/MZ 等）前面：按命中偏移再按说明长度稳定排
    hits.sort(key=lambda x: (x[2], x[0]))
    return hits


def main():
    ap = argparse.ArgumentParser(description="文件头识别：按魔数判断真实类型，并对比扩展名提示伪装",
                                 epilog="示例: file_magic.py --file mystery.bin")
    ap.add_argument("--file", required=True, help="要检测的文件路径")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    path = a.file
    if not os.path.isfile(path):
        msg = "文件不存在: %s" % path
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg, file=sys.stderr if not a.json else sys.stdout)
        return 2
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(4096)

    hits = sniff(head)
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    lines = ["[文件] %s（%d 字节）" % (os.path.basename(path), size),
             "[头 16 字节] %s" % (head[:16].hex(" "))]
    payload = {"ok": True, "file": path, "size": size, "magic_hex": head[:16].hex(), "ext": ext, "matches": []}

    if not hits:
        # 不是已知魔数：看看像不像纯文本
        text_like = head[:256] and all(32 <= b < 127 or b in (9, 10, 13) for b in head[:256])
        guess = "纯文本（前 256 字节全是可打印 ASCII）" if text_like else "未知（不在已知魔数表里）"
        lines.append("[识别] %s" % guess)
        payload["matches"].append({"type": guess, "exts": [], "offset": 0})
        payload["primary"] = guess
        payload["mismatch"] = False
        if text_like:
            first = head.split(b"\n", 1)[0][:80].decode("ascii", "replace")
            lines.append("       第一行: %s" % first)
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
        return 0

    primary = hits[0]
    for desc, exts, off in hits:
        lines.append("[识别] %s%s" % (desc, "" if off == 0 else "（命中偏移 %d）" % off))
        payload["matches"].append({"type": desc, "exts": sorted(exts), "offset": off})

    mismatch = False
    if ext:
        if ext in primary[1]:
            lines.append("[扩展名] .%s 与文件头一致 ✓" % ext)
        else:
            mismatch = True
            lines.append("[扩展名] ⚠ 扩展名 .%s 与文件头（%s）不一致 —— 疑似改过后缀！" % (ext, primary[0]))
    else:
        lines.append("[扩展名] （文件没有扩展名）")
    payload["primary"] = primary[0]
    payload["mismatch"] = mismatch
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())