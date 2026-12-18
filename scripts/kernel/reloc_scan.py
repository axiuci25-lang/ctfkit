#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""reloc_scan.py — 解析 .ko/ELF 的重定位表，看它引用了哪些函数/数据符号（CTFkit · 内核 kernel 原创 · 第 16 轮）

.ko 里 .rela.text 等重定位段记录「哪里调了哪个符号」：每条 R_X86_64_PLT32 / PC32 / 64 指向 symtab 里的符号。
本工具列出所有重定位：目标段、偏移、类型（R_X86_64_*）、符号名、addend；并汇总被引用的符号名（targets）。
用途：stripped 后仍可看重定位知道调了 commit_creds / copy_from_user / _printk 等哪些内核函数（攻击面/信息泄露点）。

用法示例：
    python scripts/kernel/reloc_scan.py --file vuln.ko
    python scripts/kernel/reloc_scan.py --file vuln.ko --json
"""
import argparse
import json
import os
import struct
import sys

RELOC64 = {0: "NONE", 1: "R_X86_64_64", 2: "R_X86_64_PC32", 3: "GOT32", 4: "R_X86_64_PLT32", 5: "COPY", 6: "GLOB_DAT",
           7: "JUMP_SLOT", 8: "RELATIVE", 10: "R_X86_64_32", 11: "R_X86_64_32S", 41: "R_X86_64_GOTPCRELX", 42: "R_X86_64_REX_GOTPCRELX"}
RELOC32 = {0: "NONE", 1: "R_386_32", 2: "R_386_PC32"}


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
        h = struct.unpack(en + "HHIQQQIHHHHHH", data[16:64]); sh_fmt, sz = "IIQQQQIIQQ", 64
    elif cls == 1:
        h = struct.unpack(en + "HHIIIIIHHHHHH", data[16:52]); sh_fmt, sz = "IIIIIIIIII", 40
    else:
        raise ValueError("未知 ELF class")
    shoff, shent, shnum, shstrndx = h[5], h[10], h[11], h[12]
    if shoff == 0 or shnum == 0:
        raise ValueError("没有段表（e_shoff=0），无法解析重定位")
    if shent:
        sz = shent
    raw = []
    for i in range(shnum):
        off = shoff + i * sz
        if off + sz > len(data):
            break
        raw.append(struct.unpack(en + sh_fmt, data[off:off + sz]))
    strb = b""
    if shstrndx < len(raw):
        r = raw[shstrndx]
        strb = data[r[4]:r[4] + r[5]]
    secs = [{"idx": i, "name": cstr(strb, r[0]), "type": r[1], "offset": r[4], "size": r[5], "link": r[6], "info": r[7], "entsize": r[9]}
            for i, r in enumerate(raw)]
    relocs = []
    sym_cache = {}

    def sym_name(symtab_idx, sym_i):
        key = (symtab_idx, sym_i)
        if key in sym_cache:
            return sym_cache[key]
        st = secs[symtab_idx] if symtab_idx < len(secs) else None
        name = ""
        if st and st["type"] in (2, 11):
            link = st["link"]
            lstr = data[secs[link]["offset"]:secs[link]["offset"] + secs[link]["size"]] if link < len(secs) else b""
            esz = st["entsize"] or (24 if cls == 2 else 16)
            off = st["offset"] + sym_i * esz
            if off + esz <= len(data):
                if cls == 2:
                    st_name = struct.unpack(en + "I", data[off:off + 4])[0]
                else:
                    st_name = struct.unpack(en + "I", data[off:off + 4])[0]
                name = cstr(lstr, st_name)
        sym_cache[key] = name
        return name

    for s in secs:
        if s["type"] not in (4, 9):  # RELA / REL
            continue
        esz = s["entsize"] or (24 if (cls == 2 and s["type"] == 4) else (16 if (cls == 2 or s["type"] == 9) else 8))
        target = secs[s["info"]]["name"] if s["info"] < len(secs) else "?"
        n = s["size"] // esz if esz else 0
        for i in range(n):
            off = s["offset"] + i * esz
            if off + esz > len(data):
                break
            if cls == 2 and s["type"] == 4:
                r_off, r_info, r_add = struct.unpack(en + "QQq", data[off:off + 24])
                sym, rtype = r_info >> 32, r_info & 0xFFFFFFFF
                tname = RELOC64.get(rtype, str(rtype))
            elif cls == 2:
                r_off, r_info = struct.unpack(en + "QQ", data[off:off + 16]); r_add = 0
                sym, rtype = r_info >> 32, r_info & 0xFFFFFFFF
                tname = RELOC64.get(rtype, str(rtype))
            else:
                r_off, r_info = struct.unpack(en + "II", data[off:off + 8]); r_add = 0
                sym, rtype = r_info >> 8, r_info & 0xFF
                tname = RELOC32.get(rtype, str(rtype))
            relocs.append({"section": s["name"], "target_section": target, "offset": "0x%x" % r_off,
                           "type": tname, "symbol": sym_name(s["link"], sym), "addend": r_add})
    targets = sorted({r["symbol"] for r in relocs if r["symbol"]})
    return {"class": cls, "reloc_count": len(relocs), "targets": targets, "relocs": relocs}


def main():
    ap = argparse.ArgumentParser(description="解析 ELF/.ko 的重定位表（RELA/REL）：符号引用列表 + 被引用符号汇总 targets",
                                 epilog="示例: reloc_scan.py --file vuln.ko --json")
    ap.add_argument("--file", required=True, help=".ko / ELF 文件")
    ap.add_argument("--grep", default="", help="只列符号名含该关键字的 relocation（不区分大小写）")
    ap.add_argument("--max", type=int, default=40, help="最多列多少条重定位（默认 40）")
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
        r = parse(data)
    except Exception as e:
        return fail("ELF 解析失败: %s" % e)
    kw = a.grep.lower()
    relocs = [x for x in r["relocs"] if not kw or kw in x["symbol"].lower()]
    targets = [t for t in r["targets"] if not kw or kw in t.lower()]
    log = ["[重定位] %s | ELF%d | 重定位 %d 条 | 被引用符号 %d 个" % (os.path.basename(a.file), r["class"] * 32, r["reloc_count"], len(r["targets"]))]
    log.append("  targets: " + ", ".join(targets[:50]))
    for x in relocs[:a.max]:
        log.append("  %-12s +0x%-6s %-22s %s (addend=%d)" % (x["target_section"], x["offset"], x["type"], x["symbol"] or "-", x["addend"]))
    if r["reloc_count"] == 0:
        log.append("  （没有重定位段：可能是可执行 vmlinux 或已被链接的 ELF）")
    payload = {"ok": True, "file": a.file, "class": r["class"], "reloc_count": r["reloc_count"], "target_count": len(r["targets"]),
               "targets": targets[:80], "relocs": relocs[:a.max]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())