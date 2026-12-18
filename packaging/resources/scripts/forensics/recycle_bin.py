#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recycle_bin.py — 解析 Windows 回收站 $I 元数据文件（原路径/删除时间/大小）（CTFkit · 取证 forensics 原创 · 第 17 轮）

Windows 回收站里每个被删文件旁边有个 `$IXXXXXX` 元数据文件（`$RXXXXXX` 才是内容）：
  v2（Win10/11，最常见）：8 字节版本头(0x02) + 8 字节原始大小 + 8 字节删除时间 FILETIME + UTF-16LE 原始完整路径
  v1（Win7/8）：8 字节版本头(0x01) + 8 字节大小 + 8 字节 FILETIME + 原始路径
本工具解出：版本、原始路径、删除时间（UTC）、文件大小；--file 给 $I 文件或整个 $Recycle.Bin 目录里任选。

用法示例：
    python scripts/forensics/recycle_bin.py --file '$IABCDEF.txt'
    python scripts/forensics/recycle_bin.py --file '$IABCDEF.txt' --json
"""
import argparse
import datetime
import json
import os
import struct
import sys

FT_BASE = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def ft_to_str(ft: int) -> str:
    if not ft:
        return ""
    try:
        return (FT_BASE + datetime.timedelta(microseconds=ft / 10)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def parse_recycle(data: bytes):
    if len(data) < 24:
        raise ValueError("文件太短（<24 字节，不像 $I 元数据）")
    ver = struct.unpack("<Q", data[0:8])[0]
    if ver not in (1, 2):
        raise ValueError("不是 $I 文件（版本字段 %d 不是 1/2）" % ver)
    size = struct.unpack("<Q", data[8:16])[0]
    ft = struct.unpack("<Q", data[16:24])[0]
    tail = data[24:]
    if ver == 2:
        path = tail.decode("utf-16-le", "replace").rstrip("\x00")
    else:
        path = tail.decode("latin-1", "replace").rstrip("\x00")
    return {"version": ver, "orig_size": size, "deleted_at": ft_to_str(ft), "orig_path": path}


def main():
    ap = argparse.ArgumentParser(description="解析 Windows 回收站 $I 元数据文件：原路径 / 删除时间(UTC) / 大小",
                                 epilog="示例: recycle_bin.py --file \"$IABCDEF.txt\" --json")
    ap.add_argument("--file", required=True, help="$I 元数据文件")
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
        r = parse_recycle(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    log = ["[回收站 $I] %s | v%d | 删除时间 %s" % (os.path.basename(a.file), r["version"], r["deleted_at"] or "-"),
           "  原始路径 : %s" % (r["orig_path"] or "-"),
           "  原始大小 : %d 字节" % r["orig_size"],
           "  提示: 内容在同目录的 $R%s（把文件名开头的 $I 换成 $R 就是被删文件本体）" % os.path.basename(a.file)[2:8]]
    payload = dict(r, ok=True, file=a.file)
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())