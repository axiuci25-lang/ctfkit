#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""modinfo.py — 解析 Linux 内核模块 (.ko) 的 .modinfo 段（CTFkit · 内核 kernel 原创 · 第 14 轮）

.ko 是 ELF，里面有个 .modinfo 段：以 NUL 分隔的 key=value 串（license/author/description/vermagic/depends/parm/parmtype/alias…）。
内核题拿到一个驱动先用它看：模块名、vermagic（对应内核版本/编译选项）、参数（parm）、别名（alias，常泄露支持的设备）；
再确认有没有 .gnu.linkonce.this_module 段（说明确实是内核模块）。

用法示例：
    python scripts/kernel/modinfo.py --file vuln.ko
    python scripts/kernel/modinfo.py --file vuln.ko --json
"""
import argparse
import json
import os
import struct
import sys

XZ_MAGIC = b"\xfd7zXZ\x00"


def cstr(blob, off):
    e = blob.find(b"\x00", off)
    return blob[off:e if e >= 0 else len(blob)].decode("utf-8", "replace") if 0 <= off < len(blob) else ""


def read_sections(data: bytes):
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("不是 ELF 文件")
    cls, en_b = data[4], data[5]
    en = "<" if en_b == 1 else ">"
    if cls == 2:
        h = struct.unpack(en + "HHIQQQIHHHHHH", data[16:64]); fmt, sz = "IIQQQQIIQQ", 64
    elif cls == 1:
        h = struct.unpack(en + "HHIIIIIHHHHHH", data[16:52]); fmt, sz = "IIIIIIIIII", 40
    else:
        raise ValueError("未知 ELF class")
    shoff, shent, shnum, shstrndx = h[5], h[10], h[11], h[12]
    if shoff == 0 or shnum == 0:
        return []
    if shent:
        sz = shent
    raw = []
    for i in range(shnum):
        off = shoff + i * sz
        if off + sz > len(data):
            break
        raw.append(struct.unpack(en + fmt, data[off:off + sz]))
    strb = b""
    if shstrndx < len(raw):
        r = raw[shstrndx]
        strb = data[r[4]:r[4] + r[5]]
    return [{"name": cstr(strb, r[0]), "type": r[1], "offset": r[4], "size": r[5]} for r in raw]


def main():
    ap = argparse.ArgumentParser(description="解析 .ko 内核模块的 .modinfo 段（license/vermagic/parm/alias…）",
                                 epilog="示例: modinfo.py --file vuln.ko --json")
    ap.add_argument("--file", required=True, help=".ko 内核模块文件（未压缩）")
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
    except Exception as e:
        return fail("读取失败: %s" % e)
    if data.startswith(XZ_MAGIC):
        return fail("这是 xz 压缩的内核模块（.ko.xz），先解压再分析：xz -d 或 python -c \"import lzma;open('a.ko','wb').write(lzma.decompress(open('a.ko.xz','rb').read()))\"")
    try:
        secs = read_sections(data)
    except Exception as e:
        return fail("ELF 解析失败: %s" % e)
    by_name = {s["name"]: s for s in secs}
    mi = by_name.get(".modinfo")
    has_this_module = ".gnu.linkonce.this_module" in by_name
    if not mi:
        log = ["[modinfo] %s | 没有 .modinfo 段 → 这不是内核模块（普通 ELF / vmlinux？）| 段: %s" % (
            os.path.basename(a.file), ", ".join(s["name"] for s in secs[:12]))]
        payload = {"ok": True, "is_module": False, "file": a.file, "has_this_module": has_this_module}
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
        return 0
    blob = data[mi["offset"]:mi["offset"] + mi["size"]]
    entries = []
    for item in blob.split(b"\x00"):
        if not item:
            continue
        s = item.decode("utf-8", "replace")
        if "=" in s:
            k, v = s.split("=", 1)
            entries.append((k, v))
    fields, params, aliases = {}, {}, []
    for k, v in entries:
        if k == "parm":
            name, _, desc = v.partition(":")
            params.setdefault(name, {"name": name, "type": "", "desc": desc})
        elif k == "parmtype":
            name, _, typ = v.partition(":")
            params.setdefault(name, {"name": name, "type": "", "desc": ""})["type"] = typ
        elif k == "alias":
            aliases.append(v)
        else:
            fields[k] = v
    license_ = fields.get("license", "")
    vermagic = fields.get("vermagic", "")
    log = ["[modinfo] %s | 内核模块 ✓ (.this_module %s)" % (fields.get("name") or os.path.basename(a.file), "有" if has_this_module else "无"),
           "  license   : %s" % (license_ or "-"),
           "  author    : %s" % (fields.get("author", "-")),
           "  description: %s" % (fields.get("description", "-")),
           "  vermagic  : %s" % (vermagic or "-"),
           "  depends   : %s" % (fields.get("depends", "-") or "(none)")]
    if license_ and "GPL" not in license_:
        log.append("  [注意] license 非 GPL → 不能调用 EXPORT_SYMBOL_GPL 的符号")
    for p in params.values():
        log.append("  [参数] %s : %s %s" % (p["name"], p["type"] or "?", ("— " + p["desc"]) if p["desc"] else ""))
    if aliases:
        log.append("  [alias ×%d] %s" % (len(aliases), "; ".join(aliases[:5])))
    payload = {"ok": True, "is_module": True, "file": a.file, "has_this_module": has_this_module,
               "name": fields.get("name", ""), "license": license_, "author": fields.get("author", ""),
               "description": fields.get("description", ""), "vermagic": vermagic, "depends": fields.get("depends", ""),
               "params": list(params.values()), "aliases": aliases[:20], "fields": fields}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())