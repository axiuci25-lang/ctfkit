#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dex_info.py — Android DEX 文件头 + 字符串表/类型/类名摘要（CTFkit 原创 · reverse 扩展 · 第 12 轮）

解析 classes.dex（或 APK 里解出来的 .dex）：magic `dex\\n035\\0` → 版本；文件大小、字符串数、类型数、
方法数、类数；读出字符串表（前 100 条）、类型描述符（前 50）、class_defs 对应的类名（前 50）。
配合 apk_info / dex_strings 做安卓逆向第一步的快速摸底。

用法示例：
    python scripts/reverse/18_extra/dex_info.py --file classes.dex
"""
import argparse
import json
import struct
import sys


def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def uleb(b, off):
    shift = result = 0
    while True:
        byte = b[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, off
        shift += 7


def parse(data):
    if len(data) < 0x70 or data[:4] != b"dex\n" or data[7:8] != b"\x00":
        raise ValueError("不是 DEX 文件（magic 应为 dex\\n0xx\\0）")
    version = data[4:7].decode("ascii", "replace")
    file_size, header_size = u32(data, 32), u32(data, 36)
    s_cnt, s_off = u32(data, 56), u32(data, 60)
    t_cnt, t_off = u32(data, 64), u32(data, 68)
    m_cnt, m_off = u32(data, 88), u32(data, 92)
    c_cnt, c_off = u32(data, 96), u32(data, 100)
    strings = []
    for i in range(min(s_cnt, 500)):
        so = u32(data, s_off + 4 * i)
        _, p = uleb(data, so)
        end = data.find(b"\x00", p)
        if end < 0:
            break
        strings.append(data[p:end].decode("utf-8", "replace"))
    types = []
    for i in range(min(t_cnt, 200)):
        idx = u32(data, t_off + 4 * i)
        types.append(strings[idx] if 0 <= idx < len(strings) else "?")
    classes = []
    for i in range(min(c_cnt, 200)):
        cidx = u32(data, c_off + 32 * i)
        if 0 <= cidx < len(types):
            classes.append(types[cidx])
    return {"version": version, "file_size": file_size, "header_size": header_size,
            "string_count": s_cnt, "type_count": t_cnt, "method_count": m_cnt, "class_count": c_cnt,
            "strings": strings[:100], "types": types[:50], "classes": classes[:50]}


def main():
    ap = argparse.ArgumentParser(description="解析 DEX：版本/文件大小/字符串数/类型数/方法数/类数 + 字符串表/类型/类名摘要",
                                 epilog="示例: dex_info.py --file classes.dex")
    ap.add_argument("--file", required=True, help=".dex 文件路径")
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
    log = ["[DEX] %s  version=%s  file_size=%d  strings=%d types=%d methods=%d classes=%d" % (
        a.file, info["version"], info["file_size"], info["string_count"], info["type_count"], info["method_count"], info["class_count"]),
           "  classes: " + (", ".join(info["classes"][:10]) or "-"),
           "  strings[0:15]: " + ", ".join(repr(s) for s in info["strings"][:15])]
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())