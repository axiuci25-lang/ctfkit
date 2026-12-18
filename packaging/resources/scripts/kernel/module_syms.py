#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""module_syms.py — 解析内核模块(.ko)/ELF 的「未定义导入符号」与「导出符号」（CTFkit · 内核 kernel 原创 · 第 15 轮）

内核题拿到一个 .ko：先看它用到了哪些内核函数（未定义符号 UND：copy_from_user / commit_creds / prepare_kernel_cred…），
再看它自己导出了什么（EXPORT_SYMBOL / 全局函数），以及 __ksymtab_strings 段里的导出符号名清单。
字段来自 ELF .symtab（类型 FUNC/OBJECT，绑定 GLOBAL）；没有符号表时退化为解析 __ksymtab_strings 可读串。

用法示例：
    python scripts/kernel/module_syms.py --file vuln.ko
    python scripts/kernel/module_syms.py --file vuln.ko --json
"""
import argparse
import json
import os
import struct
import sys

ST_TYPES = {1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE"}


def cstr(blob, off):
    if off < 0 or off >= len(blob):
        return ""
    e = blob.find(b"\x00", off)
    return blob[off:e if e >= 0 else len(blob)].decode("utf-8", "replace")


def parse(data: bytes):
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("不是 ELF 文件")
    cls, en_b = data[4], data[5]
    en = "<" if en_b == 1 else ">"
    if cls == 2:
        h = struct.unpack(en + "HHIQQQIHHHHHH", data[16:64]); sh_fmt, sh_sz = "IIQQQQIIQQ", 64
        sym_fmt, sym_sz = "IBBHQQ", 24
    elif cls == 1:
        h = struct.unpack(en + "HHIIIIIHHHHHH", data[16:52]); sh_fmt, sh_sz = "IIIIIIIIII", 40
        sym_fmt, sym_sz = "IIIBBH", 16
    else:
        raise ValueError("未知 ELF class")
    shoff, e_shentsize, shnum, shstrndx = h[5], h[10], h[11], h[12]
    if shoff == 0 or shnum == 0:
        return {"imports": [], "exports": [], "ksymtab_strings": [], "symbols_total": 0, "has_symtab": False}, data, cls
    if e_shentsize:
        sh_sz = e_shentsize
    raw = []
    for i in range(shnum):
        off = shoff + i * sh_sz
        if off + sh_sz > len(data):
            break
        raw.append(struct.unpack(en + sh_fmt, data[off:off + sh_sz]))
    strb = b""
    if shstrndx < len(raw):
        r = raw[shstrndx]
        strb = data[r[4]:r[4] + r[5]]
    secs = [{"name": cstr(strb, r[0]), "type": r[1], "offset": r[4], "size": r[5], "link": r[6], "entsize": r[9] or sym_sz}
            for r in raw]
    imports, exports, ksymstrings = [], [], []
    for s in secs:
        if s["name"] == "__ksymtab_strings":
            blob = data[s["offset"]:s["offset"] + s["size"]]
            for item in blob.split(b"\x00"):
                if item:
                    ksymstrings.append(item.decode("utf-8", "replace"))
    symtab = next((s for s in secs if s["type"] == 2), None)
    total = 0
    if symtab:
        link = symtab["link"]
        lstr = data[secs[link]["offset"]:secs[link]["offset"] + secs[link]["size"]] if link < len(secs) else b""
        esz = symtab["entsize"] or sym_sz
        n = symtab["size"] // esz
        for i in range(n):
            off = symtab["offset"] + i * esz
            if off + esz > len(data):
                break
            v = struct.unpack(en + sym_fmt, data[off:off + esz])
            if cls == 2:
                st_name, st_info, _o, st_shndx, st_value, st_size = v
            else:
                st_name, st_value, st_size, st_info, _o, st_shndx = v
            name = cstr(lstr, st_name)
            if not name:
                continue
            total += 1
            bind, typ = st_info >> 4, st_info & 0xF
            if st_shndx == 0 and typ != 3:  # UND
                if name not in imports:
                    imports.append(name)
            elif bind == 1 and st_shndx != 0:  # GLOBAL defined
                exports.append({"name": name, "type": ST_TYPES.get(typ, str(typ)), "addr": "0x%x" % st_value, "size": st_size})
    return {"imports": sorted(imports), "exports": exports, "ksymtab_strings": ksymstrings, "symbols_total": total,
            "has_symtab": bool(symtab)}, data, cls


def main():
    ap = argparse.ArgumentParser(description="解析 .ko/ELF 的未定义导入符号（用到的内核函数）与导出符号（含 __ksymtab_strings）",
                                 epilog="示例: module_syms.py --file vuln.ko --json")
    ap.add_argument("--file", required=True, help=".ko / ELF 文件")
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
        r, _data, cls = parse(data)
    except Exception as e:
        return fail("ELF 解析失败: %s" % e)
    log = ["[模块符号] %s | ELF%d | symtab %s | 符号总数 %d | 导入(UND) %d | 导出(GLOBAL) %d | ksymtab_strings %d" % (
        os.path.basename(a.file), cls, "有" if r["has_symtab"] else "无（stripped）", r["symbols_total"], len(r["imports"]), len(r["exports"]), len(r["ksymtab_strings"]))]
    if r["imports"]:
        log.append("  导入(用到的内核符号): " + ", ".join(r["imports"][:40]))
    for e in r["exports"][:20]:
        log.append("  导出: %-28s %-6s %s (%d B)" % (e["name"], e["type"], e["addr"], e["size"]))
    if r["ksymtab_strings"]:
        log.append("  __ksymtab_strings(EXPORT_SYMBOL 名): " + ", ".join(r["ksymtab_strings"][:40]))
    if not r["imports"] and not r["exports"] and not r["ksymtab_strings"]:
        log.append("  （没有符号表也没有 __ksymtab_strings：可能被 strip 或不是内核模块）")
    payload = dict(r, ok=True, file=a.file, class_bits=(64 if cls == 2 else 32))
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())