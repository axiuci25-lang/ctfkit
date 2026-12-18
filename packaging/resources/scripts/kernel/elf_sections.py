#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""elf_sections.py — vmlinux / 内核模块 ELF 段表与符号查找（CTFkit · 内核 kernel 原创 · 第 14 轮）

内核题第一步常是看 vmlinux / .ko 的段（.text/.rodata/.data/.init.text）和关键符号地址
（commit_creds / prepare_kernel_cred / modprobe_path / core_pattern 等）。支持 ELF32/64、大小端。
有 .symtab 时按 --symbols 精确/子串查找；没有符号表（stripped）时给出段地址，方便你配合基址算偏移。

用法示例：
    python scripts/kernel/elf_sections.py --file vmlinux
    python scripts/kernel/elf_sections.py --file vmlinux --symbols "commit_creds;prepare_kernel_cred;modprobe_path" --json
    python scripts/kernel/elf_sections.py --file vuln.ko --grep ".text;.modinfo" --json
"""
import argparse
import json
import os
import struct
import sys

MACHINES = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 243: "RISC-V", 8: "MIPS"}
SH_TYPES = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH", 6: "DYNAMIC", 7: "NOTE",
            8: "NOBITS", 9: "REL", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY", 16: "PREINIT_ARRAY"}
E_TYPES = {1: "REL(.o/.ko)", 2: "EXEC", 3: "DYN(PIE/.so)", 4: "CORE"}
ST_TYPES = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE", 6: "TLS"}


def cstr(blob: bytes, off: int) -> str:
    if off < 0 or off >= len(blob):
        return ""
    e = blob.find(b"\x00", off)
    return blob[off:e if e >= 0 else len(blob)].decode("utf-8", "replace")


def parse_elf(data: bytes):
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("不是 ELF 文件")
    cls, endian_b = data[4], data[5]
    if cls not in (1, 2) or endian_b not in (1, 2):
        raise ValueError("未知 ELF class/endian")
    en = "<" if endian_b == 1 else ">"
    if cls == 2:
        h = struct.unpack(en + "HHIQQQIHHHHHH", data[16:64])
        sh_fmt, sh_sz = "IIQQQQIIQQ", 64
    else:
        h = struct.unpack(en + "HHIIIIIHHHHHH", data[16:52])
        sh_fmt, sh_sz = "IIIIIIIIII", 40
    e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags, _ehsz, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = h
    if e_shoff == 0 or e_shnum == 0:
        raise ValueError("没有段表（e_shoff/e_shnum=0）")
    if e_shentsize and e_shentsize != sh_sz:
        sh_sz = e_shentsize
    raw = []
    for i in range(e_shnum):
        off = e_shoff + i * sh_sz
        if off + sh_sz > len(data):
            break
        raw.append(struct.unpack(en + sh_fmt, data[off:off + sh_sz]))
    shstr = raw[e_shstrndx] if e_shstrndx < len(raw) else None
    shstr_blob = data[shstr[4]:shstr[4] + shstr[5]] if shstr and shstr[1] != 8 else b""
    sections = []
    for r in raw:
        sections.append({"name": cstr(shstr_blob, r[0]) if shstr_blob else "", "type": SH_TYPES.get(r[1], str(r[1])),
                         "addr": r[3], "offset": r[4], "size": r[5], "link": r[6], "entsize": r[9]})
    elf = {"class": 64 if cls == 2 else 32, "endian": "LE" if endian_b == 1 else "BE", "machine": MACHINES.get(e_machine, str(e_machine)),
           "e_machine": e_machine, "type": E_TYPES.get(e_type, str(e_type)), "entry": e_entry, "phnum": e_phnum,
           "shnum": e_shnum, "sections": sections, "shstr_blob": shstr_blob, "data": data}
    return elf


def parse_symbols(elf, sec):
    """返回 [(name, value, size, type, shndx)]。"""
    data = elf["data"]
    shs = elf["sections"]
    if sec["type"] not in ("SYMTAB", "DYNSYM"):
        return []
    entsize = sec["entsize"] or (24 if elf["class"] == 64 else 16)
    fmt = "IBBHQQ" if elf["class"] == 64 else "IIIBBH"
    en = "<" if elf["endian"] == "LE" else ">"
    strtab = shs[sec["link"]] if sec["link"] < len(shs) else None
    strblob = data[strtab["offset"]:strtab["offset"] + strtab["size"]] if strtab else b""
    out = []
    n = sec["size"] // entsize if entsize else 0
    for i in range(n):
        off = sec["offset"] + i * entsize
        if off + entsize > len(data):
            break
        vals = struct.unpack(en + fmt, data[off:off + struct.calcsize(en + fmt)])
        if elf["class"] == 64:
            st_name, st_info, _o, st_shndx, st_value, st_size = vals
        else:
            st_name, st_value, st_size, st_info, _o, st_shndx = vals
        name = cstr(strblob, st_name)
        if name:
            out.append((name, st_value, st_size, ST_TYPES.get(st_info & 0xF, str(st_info & 0xF)), st_shndx))
    return out


def main():
    ap = argparse.ArgumentParser(description="vmlinux / .ko ELF 段表 + 符号查找（commit_creds 等）",
                                 epilog="示例: elf_sections.py --file vmlinux --symbols \"commit_creds;modprobe_path\" --json")
    ap.add_argument("--file", required=True, help="ELF 文件（vmlinux / 内核模块 .ko / 普通 ELF）")
    ap.add_argument("--symbols", default="", help="要查的符号名，分号分隔（先精确匹配，没有则子串匹配）")
    ap.add_argument("--grep", default="", help="只关心名字含这些关键字的段（分号分隔），只影响文本输出")
    ap.add_argument("--max", type=int, default=20, help="文本输出最多列多少段（默认 20）")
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
        elf = parse_elf(data)
    except Exception as e:
        return fail("ELF 解析失败: %s" % e)
    symtab = next((s for s in elf["sections"] if s["type"] == "SYMTAB"), None)
    syms = parse_symbols(elf, symtab) if symtab else []
    found, not_found, sym_detail = {}, [], []
    for want in [x.strip() for x in a.symbols.split(";") if x.strip()]:
        exact = [s for s in syms if s[0] == want]
        if exact:
            s = exact[0]
            found[want] = "0x%x" % s[1]
            sym_detail.append({"name": s[0], "addr": "0x%x" % s[1], "size": s[2], "type": s[3], "match": "exact"})
            continue
        sub = [s for s in syms if want in s[0]]
        if sub:
            found[want] = "0x%x" % sub[0][1]
            for s in sub[:5]:
                sym_detail.append({"name": s[0], "addr": "0x%x" % s[1], "size": s[2], "type": s[3], "match": "substr"})
        else:
            not_found.append(want)
    grep = [x.strip() for x in a.grep.split(";") if x.strip()]
    show_secs = [s for s in elf["sections"] if not grep or any(g.lower() in s["name"].lower() for g in grep)]
    log = ["[ELF] %s | class=%d %s | %s | type=%s | entry=0x%x | 段 %d 个 / 程序头 %d 个" % (
        os.path.basename(a.file), elf["class"], elf["machine"], elf["endian"], elf["type"], elf["entry"], len(elf["sections"]), elf["phnum"]),
        "  符号表: %s（共 %d 个符号）" % ("有" if symtab else "无（stripped）", len(syms))]
    for s in show_secs[:a.max]:
        log.append("  %-22s %-9s addr=0x%x size=0x%x off=0x%x" % (s["name"], s["type"], s["addr"], s["size"], s["offset"]))
    for d in sym_detail:
        log.append("  [符号] 0x%x %s %s %d B (%s)" % (int(d["addr"], 16), d["name"], d["type"], d["size"], d["match"]))
    for nf in not_found:
        log.append("  [未找到] %s（可能被 stripped / 名字不同 / 是模块导出符号）" % nf)
    payload = {"ok": True, "file": a.file, "class": elf["class"], "machine": elf["machine"], "type": elf["type"],
               "entry": "0x%x" % elf["entry"], "section_count": len(elf["sections"]), "segments": elf["phnum"],
               "sections": [{"name": s["name"], "type": s["type"], "addr": "0x%x" % s["addr"], "size": s["size"], "offset": s["offset"]} for s in show_secs[:60]],
               "symbols_total": len(syms), "symbols_found": found, "symbol_detail": sym_detail, "not_found": not_found}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())