#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lnk_parse.py — 解析 Windows .lnk 快捷方式（MS-SHLLINK）：目标路径 / 时间戳 / 参数 / 工作目录（CTFkit · 取证 forensics 原创 · 第 15 轮）

.lnk 取证常见物证（「受害者双击了什么」）：头部含创建/访问/修改三个 FILETIME，LinkInfo 里有 LocalBasePath 目标路径，
StringData 里依次是 描述 / 相对路径 / 工作目录 / 命令行参数 / 图标位置（由 LinkFlags 决定是否存在、IsUnicode 决定编码）。

用法示例：
    python scripts/forensics/lnk_parse.py --file suspicious.lnk
    python scripts/forensics/lnk_parse.py --file suspicious.lnk --json
"""
import argparse
import datetime
import json
import os
import struct
import sys

FLAGS = [(0x01, "HasLinkTargetIDList"), (0x02, "HasLinkInfo"), (0x04, "HasName"), (0x08, "HasRelativePath"),
         (0x10, "HasWorkingDir"), (0x20, "HasArguments"), (0x40, "HasIconLocation"), (0x80, "IsUnicode"),
         (0x100, "ForceNoLinkInfo"), (0x200, "HasExpString"), (0x400, "RunInSeparateProcess"), (0x1000, "HasDarwinID")]
FT_BASE = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def ft_to_str(ft: int) -> str:
    if not ft:
        return ""
    try:
        return (FT_BASE + datetime.timedelta(microseconds=ft / 10)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def cstr_at(blob: bytes, off: int, enc="latin-1") -> str:
    if off < 0 or off >= len(blob):
        return ""
    e = blob.find(b"\x00", off)
    return blob[off:e if e >= 0 else len(blob)].decode(enc, "replace")


def parse_lnk(data: bytes):
    if len(data) < 0x4C or struct.unpack("<I", data[0:4])[0] != 0x4C:
        raise ValueError("不是 .lnk 文件（HeaderSize != 0x4C）")
    flags, attrs = struct.unpack("<II", data[0x14:0x1C])
    ctime, atime, mtime = struct.unpack("<QQQ", data[0x1C:0x34])
    fsize = struct.unpack("<I", data[0x34:0x38])[0]
    res = {"flags": flags, "flag_names": [n for b, n in FLAGS if flags & b], "attrs": attrs, "file_size": fsize,
           "times": {"created": ft_to_str(ctime), "accessed": ft_to_str(atime), "modified": ft_to_str(mtime)},
           "target_path": "", "relative_path": "", "working_dir": "", "arguments": "", "description": "", "icon_location": ""}
    pos = 0x4C
    if flags & 0x01:  # IDList
        if pos + 2 > len(data):
            return res
        idsz = struct.unpack("<H", data[pos:pos + 2])[0]
        pos += 2 + idsz
    if (flags & 0x02) and not (flags & 0x100):  # LinkInfo
        if pos + 0x1C <= len(data):
            li_size, li_hdr, li_flags, vol_off, lbp_off = struct.unpack("<IIIII", data[pos:pos + 20])
            cps_off = struct.unpack("<I", data[pos + 24:pos + 28])[0] if li_hdr >= 0x24 else 0
            if li_size >= 0x1C and pos + li_size <= len(data):
                lbp = cstr_at(data, pos + lbp_off) if (li_flags & 1) else ""
                cps = cstr_at(data, pos + cps_off) if cps_off else ""
                res["target_path"] = (lbp + cps) if lbp or cps else ""
                pos += li_size
    if pos < len(data):  # StringData
        uni = bool(flags & 0x80)
        for bit, key in ((0x04, "description"), (0x08, "relative_path"), (0x10, "working_dir"), (0x20, "arguments"), (0x40, "icon_location")):
            if not (flags & bit):
                continue
            if pos + 2 > len(data):
                break
            cnt = struct.unpack("<H", data[pos:pos + 2])[0]
            pos += 2
            nbytes = cnt * 2 if uni else cnt
            raw = data[pos:pos + nbytes]
            pos += nbytes
            txt = raw.decode("utf-16-le", "replace") if uni else raw.decode("latin-1", "replace")
            res[key] = txt.rstrip("\x00")
    return res


def main():
    ap = argparse.ArgumentParser(description="解析 Windows .lnk 快捷方式：目标路径/时间戳/参数/工作目录/描述",
                                 epilog="示例: lnk_parse.py --file suspicious.lnk --json")
    ap.add_argument("--file", required=True, help=".lnk 文件")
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
        r = parse_lnk(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    log = ["[lnk] %s | flags=%s | 文件大小 %d 字节" % (os.path.basename(a.file), ",".join(r["flag_names"]) or "-", r["file_size"]),
           "  目标路径 : %s" % (r["target_path"] or "-"),
           "  工作目录 : %s" % (r["working_dir"] or "-"),
           "  参数     : %s" % (r["arguments"] or "-"),
           "  描述     : %s" % (r["description"] or "-"),
           "  相对路径 : %s" % (r["relative_path"] or "-"),
           "  时间     : 创建 %s | 访问 %s | 修改 %s" % (r["times"]["created"] or "-", r["times"]["accessed"] or "-", r["times"]["modified"] or "-")]
    payload = dict(r, ok=True, file=a.file)
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())