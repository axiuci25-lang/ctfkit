#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""macho_info.py — Mach-O / Fat 二进制头解析（CTFkit 原创 · reverse 扩展 · 第 12 轮）

解析 macOS/iOS 的 Mach-O：magic（64/32 / 大小端 / FAT 通用二进制）、cputype（ARM64/X86_64…）、
filetype（EXECUTE/DYLIB…）、ncmds；遍历 load commands 列出 segment 名（__TEXT/__DATA…）与依赖 dylib 列表；
FAT（0xCAFEBABE）则列出内部各架构条目。

用法示例：
    python scripts/reverse/18_extra/macho_info.py --file app_binary
"""
import argparse
import json
import struct
import sys

MAGICS = {
    b"\xcf\xfa\xed\xfe": ("64", "<"), b"\xce\xfa\xed\xfe": ("32", "<"),
    b"\xfe\xed\xfa\xcf": ("64", ">"), b"\xfe\xed\xfa\xce": ("32", ">"),
    b"\xca\xfe\xba\xbe": ("fat", ">"),
}
CPU = {0x0100000C: "ARM64", 0x01000007: "X86_64", 7: "X86", 12: "ARM", 0x0200000C: "ARM64_32", 18: "POWERPC"}
FILETYPE = {1: "OBJECT", 2: "EXECUTE", 3: "FVMLIB", 4: "CORE", 5: "PRELOAD", 6: "DYLIB", 7: "DYLINKER",
            8: "BUNDLE", 9: "DYLIB_STUB", 10: "DSYM", 11: "KEXT_BUNDLE"}
DYLIB_CMDS = {0xC, 0xD, 0x80000018, 0x8000001F, 0x80000023}


def parse(data):
    if len(data) < 28:
        raise ValueError("文件太短")
    kind, en = MAGICS.get(data[:4], (None, None))
    if kind is None:
        raise ValueError("不是 Mach-O（magic=%s）" % data[:4].hex())
    if kind == "fat":
        n = struct.unpack_from(en + "I", data, 4)[0]
        arches = []
        for i in range(min(n, 16)):
            off = 8 + 20 * i
            if off + 20 > len(data):
                break
            cpu, sub, offset, size, align = struct.unpack_from(en + "IIIII", data, off)
            arches.append({"cputype": CPU.get(cpu, hex(cpu)), "subtype": sub, "offset": offset, "size": size, "align": align})
        return {"kind": "fat", "magic": "0xCAFEBABE", "arch_count": n, "arches": arches}
    cputype, subtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(en + "IIIIII", data, 4)
    off = 32 if kind == "64" else 28
    segments, dylibs = [], []
    for _ in range(min(ncmds, 4096)):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(en + "II", data, off)
        if cmdsize < 8:
            break
        if cmd in (0x19, 0x1) and off + 24 <= len(data):
            seg = data[off + 8:off + 24].split(b"\x00")[0].decode("utf-8", "replace")
            if seg:
                segments.append(seg)
        elif cmd in DYLIB_CMDS and off + 12 <= len(data):
            noff = struct.unpack_from(en + "I", data, off + 8)[0]
            start = off + noff
            end = data.find(b"\x00", start)
            if 0 <= start < len(data) and end > start:
                dylibs.append(data[start:end].decode("utf-8", "replace"))
        off += cmdsize
    return {"kind": kind, "magic": data[:4].hex(), "endian": "little" if en == "<" else "big",
            "cputype": CPU.get(cputype, hex(cputype)), "subtype": subtype,
            "filetype": FILETYPE.get(filetype, str(filetype)), "ncmds": ncmds, "sizeofcmds": sizeofcmds,
            "flags": flags, "segments": segments, "dylibs": dylibs}


def main():
    ap = argparse.ArgumentParser(description="解析 Mach-O / Fat 头：magic、CPU、filetype、segments、依赖 dylibs（FAT 列架构）",
                                 epilog="示例: macho_info.py --file app_binary")
    ap.add_argument("--file", required=True, help="Mach-O 文件路径")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        data = open(a.file, "rb").read()
    except OSError as e:
        print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件")
        return 2
    try:
        info = parse(data)
    except Exception as e:
        msg = "解析失败: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    out = {"ok": True, "file": a.file, **info}
    if info["kind"] == "fat":
        log = ["[Mach-O FAT] %s 含 %d 个架构" % (a.file, info["arch_count"])]
        log += ["  %s offset=0x%X size=%d" % (x["cputype"], x["offset"], x["size"]) for x in info["arches"]]
    else:
        log = ["[Mach-O %s] %s  %s  filetype=%s  ncmds=%d" % (info["kind"], a.file, info["cputype"], info["filetype"], info["ncmds"]),
               "  segments: " + (", ".join(info["segments"]) or "-"),
               "  dylibs: " + (", ".join(info["dylibs"]) or "-")]
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())