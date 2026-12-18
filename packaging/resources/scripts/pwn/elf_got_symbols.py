#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""elf_got_symbols.py — ELF 动态符号 / GOT / 重定位速查（CTFkit · Pwn 扩展原创）

解析 ELF32/64（小端/大端）：节区表 → .dynsym + 关联的字符串表 + .rela.plt/.rel.plt，
列出每个导入函数的「名字 → GOT 偏移」（做题找 puts@got / system@plt / read@got 用）。
  --filter  只显示名字包含该子串的符号（如 system / puts）
  --json    机器可读

用法示例：
    python scripts/pwn/elf_got_symbols.py --file ./chall --filter system
    python scripts/pwn/elf_got_symbols.py --file ./chall
"""
import argparse
import json
import struct
import sys


def parse_elf(data: bytes):
    if data[:4] != b"\x7fELF":
        raise ValueError("不是 ELF（缺 \\x7fELF 魔数）")
    cls = data[4]
    endian = "<" if data[5] == 1 else ">"
    if cls == 2:
        e_shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
        e_shentsize = struct.unpack_from(endian + "H", data, 0x3A)[0]
        e_shnum = struct.unpack_from(endian + "H", data, 0x3C)[0]
        e_shstrndx = struct.unpack_from(endian + "H", data, 0x3E)[0]
        fmt_sh = endian + "IIQQQQIIQQ"
        fmt_sym = endian + "IBBHQQ"
        sym_size = 24
    elif cls == 1:
        e_shoff = struct.unpack_from(endian + "I", data, 0x20)[0]
        e_shentsize = struct.unpack_from(endian + "H", data, 0x2E)[0]
        e_shnum = struct.unpack_from(endian + "H", data, 0x30)[0]
        e_shstrndx = struct.unpack_from(endian + "H", data, 0x32)[0]
        fmt_sh = endian + "IIIIIIIIII"
        fmt_sym = endian + "IIIBBH"
        sym_size = 16
    else:
        raise ValueError("未知 ELF class=%d" % cls)

    def sh_at(i):
        v = struct.unpack_from(fmt_sh, data, e_shoff + i * e_shentsize)
        return {"name_off": v[0], "type": v[1], "flags": v[2], "addr": v[3], "offset": v[4], "size": v[5],
                "link": v[6], "info": v[7], "align": v[8], "entsize": v[9]}

    secs = [sh_at(i) for i in range(e_shnum)]
    strtab_sec = secs[e_shstrndx] if e_shstrndx < len(secs) else None
    for s in secs:
        s["name"] = _cstr(data, strtab_sec["offset"] + s["name_off"]) if strtab_sec else ""
    return {"cls": 64 if cls == 2 else 32, "endian": endian, "sections": secs}


def _cstr(data: bytes, off: int, maxlen: int = 256) -> str:
    end = data.find(b"\x00", off, off + maxlen)
    if end < 0:
        end = off + maxlen
    return data[off:end].decode("latin-1", "replace")


def dyn_symbols(data: bytes, elf):
    secs = elf["sections"]
    dynsym = next((s for s in secs if s["type"] == 11), None)  # SHT_DYNSYM
    if not dynsym:
        return None
    strtab = secs[dynsym["link"]] if dynsym["link"] < len(secs) else None
    if not strtab:
        return None
    entsize = dynsym["entsize"] or (16 if elf["cls"] == 32 else 24)
    count = dynsym["size"] // entsize
    fmt = (elf["endian"] + "IBBHQQ") if elf["cls"] == 64 else (elf["endian"] + "IIIBBH")
    syms = []
    for i in range(count):
        v = struct.unpack_from(fmt, data, dynsym["offset"] + i * entsize)
        if elf["cls"] == 64:
            st_name, _info, _other, st_shndx, st_value, st_size = v
        else:
            st_name, st_value, st_size, _info, _other, st_shndx = v
        name = _cstr(data, strtab["offset"] + st_name) if st_name else ""
        syms.append({"index": i, "name": name, "shndx": st_shndx, "value": st_value, "size": st_size})
    return syms


def relocations(data: bytes, elf, syms):
    secs = elf["sections"]
    out = []
    for s in secs:
        if s["type"] not in (4, 9):  # SHT_RELA / SHT_REL
            continue
        if not s["name"].startswith(".rel") and "plt" not in s["name"]:
            continue
        if elf["cls"] == 64:
            entsize = s["entsize"] or (24 if s["type"] == 4 else 16)
            for off in range(0, s["size"] - entsize + 1, entsize):
                r_offset, r_info = struct.unpack_from(elf["endian"] + "QQ", data, s["offset"] + off)
                sym_idx = r_info >> 32
                if 0 <= sym_idx < len(syms) and syms[sym_idx]["name"]:
                    out.append({"name": syms[sym_idx]["name"], "got": r_offset, "section": s["name"], "type": s["type"]})
        else:
            entsize = s["entsize"] or (12 if s["type"] == 4 else 8)
            for off in range(0, s["size"] - entsize + 1, entsize):
                r_offset, r_info = struct.unpack_from(elf["endian"] + "II", data, s["offset"] + off)
                sym_idx = r_info >> 8
                if 0 <= sym_idx < len(syms) and syms[sym_idx]["name"]:
                    out.append({"name": syms[sym_idx]["name"], "got": r_offset, "section": s["name"], "type": s["type"]})
    return out


def main():
    ap = argparse.ArgumentParser(description="ELF 动态符号 / GOT / 重定位速查（找 puts@got、system@plt 用）",
                                 epilog="示例: elf_got_symbols.py --file ./chall --filter system")
    ap.add_argument("--file", required=True)
    ap.add_argument("--filter", default="", help="只显示名字包含该子串的符号")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        data = open(a.file, "rb").read()
        elf = parse_elf(data)
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False) if a.json else "[!] %s" % e)
        return 2
    syms = dyn_symbols(data, elf)
    if syms is None:
        msg = "没有 .dynsym（静态链接？试试 objdump_parse / strings_scan）"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 1
    rel = relocations(data, elf, syms)
    got = {}
    for r in rel:
        got.setdefault(r["name"], r["got"])
    flt = a.filter.lower()
    rows = []
    for r in rel:
        if flt and flt not in r["name"].lower():
            continue
        rows.append(r)
    rows.sort(key=lambda r: (r["name"], r["got"]))
    lines = ["[ELF] %s：ELF%d %s；动态符号 %d 个，重定位（plt 相关）%d 条" % (
        a.file, elf["cls"], "LE" if elf["endian"] == "<" else "BE", len(syms), len(rel))]
    if not rows:
        lines.append("[!] 没有匹配 %r 的重定位项" % a.filter)
    seen = set()
    for r in rows:
        key = (r["name"], r["got"])
        if key in seen:
            continue
        seen.add(key)
        lines.append("  %-28s GOT 0x%x   (%s%s)" % (r["name"], r["got"], r["section"], " RELA" if r["type"] == 4 else " REL"))
    if not rows and not flt:
        # 没有 .rel.plt 时至少列导入符号
        for s in syms:
            if s["shndx"] == 0 and s["name"]:
                lines.append("  [导入符号] %-28s value=0x%x" % (s["name"], s["value"]))
    payload = {"ok": True, "file": a.file, "class": elf["cls"], "relocations": rows, "got_map": got}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())