#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""registry_parse.py — 解析 Windows 注册表 hive 文件（regf）里的键名与值（CTFkit · 取证 forensics 原创 · 第 15 轮）

取证题常见物证：SAM / SYSTEM / NTUSER.DAT / Software 等 hive 文件（魔数 `regf`）。本工具不依赖第三方库：
校验 regf 头（版本/root cell/大小），逐 hbin 扫 cell，解析 `nk`（键：名字/flags/ASCII 或 UTF-16）与 `vk`（值：名字/类型/内联或 hive 内数据），
数据按 REG_SZ / REG_EXPAND_SZ / REG_MULTI_SZ（UTF-16LE）解码预览，并对所有键名/值内容抓 flag{…} 形态串。

用法示例：
    python scripts/forensics/registry_parse.py --file NTUSER.DAT
    python scripts/forensics/registry_parse.py --file SYSTEM --json
"""
import argparse
import json
import os
import re
import struct
import sys

FLAG_RE = re.compile(r"(?:flag|ctf|nctf|nssctf|iscc)\{[^}\r\n]{1,200}\}", re.I)
VALUE_TYPES = {0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 5: "REG_DWORD_BIG_ENDIAN",
               6: "REG_LINK", 7: "REG_MULTI_SZ", 11: "REG_QWORD"}


def decode_name(raw: bytes, ascii_flag: bool) -> str:
    if ascii_flag:
        return raw.decode("latin-1", "replace")
    return raw.decode("utf-16-le", "replace")


def decode_data(raw: bytes, vtype: int) -> str:
    if vtype in (1, 2, 7):
        return raw.decode("utf-16-le", "replace").replace("\x00", " ").strip()
    if vtype == 4 and len(raw) >= 4:
        return "0x%08x (%d)" % (struct.unpack("<I", raw[:4])[0], struct.unpack("<I", raw[:4])[0])
    if vtype == 11 and len(raw) >= 8:
        return "0x%x" % struct.unpack("<Q", raw[:8])[0]
    txt = raw.decode("latin-1", "replace")
    return "".join(c if 32 <= ord(c) < 127 else "." for c in txt[:80])


def parse_hive(data: bytes):
    if len(data) < 4096 or data[:4] != b"regf":
        raise ValueError("不是注册表 hive 文件（缺少 regf 魔数）")
    major, minor = struct.unpack("<II", data[0x14:0x1C])
    root_off = struct.unpack("<I", data[0x24:0x28])[0]
    hbins_size = struct.unpack("<I", data[0x28:0x2C])[0]
    keys, values, flags_found = [], [], []
    # 逐 4096 对齐页找 hbin（从 4096 开始）
    off = 4096
    end = min(len(data), 4096 + hbins_size) if 0 < hbins_size <= len(data) else len(data)
    while off + 0x20 <= end:
        if data[off:off + 4] != b"hbin":
            off += 4096
            continue
        hsize = struct.unpack("<I", data[off + 8:off + 12])[0]
        if hsize < 0x20:
            break
        coff = off + 0x20
        cend = min(off + hsize, end)
        while coff + 4 <= cend:
            size = struct.unpack("<i", data[coff:coff + 4])[0]
            if size == 0:
                break
            if size < 0:
                body = data[coff + 4:coff - size]
                if len(body) >= 2:
                    sig = body[:2]
                    if sig == b"nk" and len(body) >= 0x78:
                        fl = struct.unpack("<H", body[2:4])[0]
                        nlen = struct.unpack("<H", body[0x74:0x76])[0]
                        name = decode_name(body[0x78:0x78 + nlen], bool(fl & 0x20))
                        if name:
                            keys.append(name)
                            for m in FLAG_RE.finditer(name):
                                flags_found.append(m.group(0))
                    elif sig == b"vk" and len(body) >= 0x14:
                        nlen = struct.unpack("<H", body[2:4])[0]
                        dsize = struct.unpack("<I", body[4:8])[0]
                        doff = struct.unpack("<I", body[8:12])[0]
                        vtype = struct.unpack("<I", body[12:16])[0]
                        name = decode_name(body[0x14:0x14 + nlen], True).strip("\x00")
                        if dsize & 0x80000000:
                            raw = doff.to_bytes(4, "little")[:(dsize & 0x7FFFFFFF)]
                        elif dsize <= 1 << 20 and doff + 4 + dsize <= len(data):
                            raw = data[doff + 4:doff + 4 + dsize]
                        else:
                            raw = b""
                        preview = decode_data(raw, vtype)[:200]
                        values.append({"name": name, "type": VALUE_TYPES.get(vtype, str(vtype)), "size": len(raw), "preview": preview})
                        for m in FLAG_RE.finditer(preview):
                            flags_found.append(m.group(0))
                coff += -size
            else:
                coff += size
        off += hsize if hsize >= 4096 else 4096
    return {"major": major, "minor": minor, "root_off": root_off, "hbins_size": hbins_size,
            "keys": keys, "values": values, "flag_hits": flags_found}


def main():
    ap = argparse.ArgumentParser(description="解析 Windows 注册表 hive（regf）：键名 / 值(name,type,preview) / flag 串",
                                 epilog="示例: registry_parse.py --file NTUSER.DAT --json")
    ap.add_argument("--file", required=True, help="注册表 hive 文件（regf）")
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
        hive = parse_hive(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    log = ["[注册表 hive] %s | 版本 %d.%d | root=0x%x | 键 %d 个 | 值 %d 个 | flag 命中 %d" % (
        os.path.basename(a.file), hive["major"], hive["minor"], hive["root_off"], len(hive["keys"]), len(hive["values"]), len(hive["flag_hits"]))]
    for k in hive["keys"][:15]:
        log.append("  [键] %s" % k)
    for v in hive["values"][:15]:
        log.append("  [值] %-18s %-14s %s" % (v["name"], v["type"], v["preview"][:80]))
    for fl in hive["flag_hits"][:10]:
        log.append("  [flag] %s" % fl)
    if not hive["keys"] and not hive["values"]:
        log.append("  （没扫到 nk/vk cell；hive 可能被截断或用了不支持的大单元格布局）")
    payload = {"ok": True, "file": a.file, "major": hive["major"], "minor": hive["minor"], "root_off": hive["root_off"],
               "key_count": len(hive["keys"]), "keys": hive["keys"][:80], "value_count": len(hive["values"]),
               "values": hive["values"][:80], "flag_hits": hive["flag_hits"][:20]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())