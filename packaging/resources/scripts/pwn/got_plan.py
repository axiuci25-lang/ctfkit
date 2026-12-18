#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""got_plan.py — GOT 劫持 / 部分覆写方案计算（CTFkit · pwn 原创）

给定 ELF（纯标准库解析 ELF64/ELF32 的节头与重定位）与目标符号，输出：
  * 该函数的 GOT/PLT 项地址、当前解析状态（是否已 lazy 解析）；
  * partial overwrite 需要覆写的字节数（按目标地址与 GOT 项的低字节比较）；
  * 构造 payload 的偏移提示（GOT 项在 .got.plt 中的下标）。
只解析静态信息，不执行二进制。
"""
import argparse
import json
import struct
import sys

SHT_RELA, SHT_REL, SHT_DYNSYM, SHT_STRTAB, SHT_DYNAMIC = 4, 9, 11, 3, 6
DT_PLTGOT, DT_JMPREL, DT_PLTRELSZ, DT_SYMTAB, DT_STRTAB = 3, 23, 2, 6, 5


def parse_elf(data):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("不是 ELF 文件")
    is64 = data[4] == 2
    endian = "<" if data[5] == 1 else ">"
    if is64:
        e_shoff = struct.unpack(endian + "Q", data[0x28:0x30])[0]
        e_shentsize = struct.unpack(endian + "H", data[0x3A:0x3C])[0]
        e_shnum = struct.unpack(endian + "H", data[0x3C:0x3E])[0]
        e_shstrndx = struct.unpack(endian + "H", data[0x3E:0x40])[0]
    else:
        e_shoff = struct.unpack(endian + "I", data[0x20:0x24])[0]
        e_shentsize = struct.unpack(endian + "H", data[0x2E:0x30])[0]
        e_shnum = struct.unpack(endian + "H", data[0x30:0x32])[0]
        e_shstrndx = struct.unpack(endian + "H", data[0x32:0x34])[0]
    if e_shoff == 0 or e_shnum == 0:
        raise ValueError("没有节头表（可能被 strip 或不是可执行 ELF）")
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if off + e_shentsize > len(data):
            break
        if is64:
            name, stype, flags, addr, offset, size, link, info, align, entsize = struct.unpack(
                endian + "IIQQQQIIQQ", data[off:off + 64])
        else:
            name, stype, flags, addr, offset, size, link, info, align, entsize = struct.unpack(
                endian + "IIIIIIIIII", data[off:off + 40])
        sections.append({"idx": i, "name_off": name, "type": stype, "addr": addr, "offset": offset,
                         "size": size, "link": link, "entsize": entsize})
    shstr = sections[e_shstrndx] if e_shstrndx < len(sections) else None

    def sname(sec):
        if not shstr:
            return ""
        p = shstr["offset"] + sec["name_off"]
        end = data.find(b"\x00", p)
        return data[p:end].decode("latin1", "replace") if end > p else ""

    for s in sections:
        s["name"] = sname(s)
    got_plt = next((s for s in sections if s["name"] == ".got.plt"), None)
    if got_plt is None:
        got_plt = next((s for s in sections if s["name"] == ".got"), None)
    return {"is64": is64, "endian": endian, "sections": sections, "got": got_plt,
            "dynsym": next((s for s in sections if s["type"] == SHT_DYNSYM), None),
            "dynstr": None, "rela": [s for s in sections if s["type"] in (SHT_RELA, SHT_REL)]}


def dynstr_of(elf, data):
    ds = elf["dynsym"]
    if not ds or ds["link"] >= len(elf["sections"]):
        return None
    return elf["sections"][ds["link"]]


def read_cstr(data, off):
    end = data.find(b"\x00", off)
    if end < 0:
        return ""
    return data[off:end].decode("latin1", "replace")


def find_symbol(elf, data, target):
    ds = elf["dynsym"]
    if not ds:
        return None
    st = elf["sections"][ds["link"]] if ds["link"] < len(elf["sections"]) else None
    if st is None:
        return None
    ent = ds["entsize"] or (24 if elf["is64"] else 16)
    n = ds["size"] // ent
    stride = ent
    for i in range(n):
        off = ds["offset"] + i * stride
        if off + ent > len(data):
            break
        if elf["is64"]:
            name_off, info, other, shndx, value, size = struct.unpack(elf["endian"] + "IBBHQQ", data[off:off + 24])
        else:
            name_off, value, size, info, other, shndx = struct.unpack(elf["endian"] + "IIIBBH", data[off:off + 16])
        nm = read_cstr(data, st["offset"] + name_off)
        if nm == target:
            return {"name": nm, "value": value, "size": size, "bind": info >> 4, "type": info & 0xF, "index": i}
    return None


def find_got_slot(elf, data, target):
    ds = elf["dynsym"]
    if not ds:
        return None
    st = elf["sections"][ds["link"]] if ds["link"] < len(elf["sections"]) else None
    if st is None:
        return None
    for sec in elf["rela"]:
        ent = sec["entsize"] or (24 if elf["is64"] else 16)
        n = sec["size"] // ent
        for i in range(n):
            off = sec["offset"] + i * ent
            if off + ent > len(data):
                break
            if elf["is64"]:
                r_offset, r_info, r_addend = struct.unpack(elf["endian"] + "QQq", data[off:off + 24])
                sym_idx = r_info >> 32
                rtype = r_info & 0xFFFFFFFF
            else:
                r_offset, r_info = struct.unpack(elf["endian"] + "II", data[off:off + 8])
                sym_idx = r_info >> 8
                rtype = r_info & 0xFF
            sym_off = ds["offset"] + sym_idx * (ds["entsize"] or (24 if elf["is64"] else 16))
            if sym_off + 24 > len(data):
                continue
            name_off = struct.unpack(elf["endian"] + "I", data[sym_off:sym_off + 4])[0]
            nm = read_cstr(data, st["offset"] + name_off)
            if nm == target:
                return {"slot_addr": r_offset, "reloc_type": rtype, "reloc_index": i,
                        "section": sec["name"], "got_base": elf["got"]["addr"] if elf["got"] else None}
    return None


def main():
    ap = argparse.ArgumentParser(description="GOT 劫持 / 部分覆写方案（纯标准库 ELF 解析）")
    ap.add_argument("--file", required=True, help="目标 ELF（32/64 位）")
    ap.add_argument("--symbol", default="printf", help="要劫持的函数名（默认 printf）")
    ap.add_argument("--target", default="", help="期望写入的目标地址（hex，如 system 的 PLT/GOT 或 one_gadget）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        with open(a.file, "rb") as f:
            data = f.read()
        elf = parse_elf(data)
        sym = find_symbol(elf, data, a.symbol)
        slot = find_got_slot(elf, data, a.symbol)
    except (ValueError, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2
    if not sym or not slot:
        print(json.dumps({"ok": False, "error": "找不到符号或其重定位项: %s（可能已全 RELRO / 静态链接）" % a.symbol},
                         ensure_ascii=False)); return 2
    got = slot["slot_addr"]
    info = {"ok": True, "file": a.file, "bits": 64 if elf["is64"] else 32,
            "symbol": a.symbol, "symbol_index": sym["index"], "reloc_type": slot["reloc_type"],
            "reloc_section": slot["section"], "got_slot": "0x%x" % got,
            "got_base": ("0x%x" % slot["got_base"]) if slot.get("got_base") is not None else None}
    if a.target:
        try:
            tgt = int(a.target, 16) if a.target.lower().startswith("0x") else int(a.target, 0)
        except ValueError:
            print(json.dumps({"ok": False, "error": "target 不是合法地址"}, ensure_ascii=False)); return 2
        low_bytes = (got & 0xFF) ^ (tgt & 0xFF)
        # 计算需要覆写的最少字节数（从最低字节起，连续的相同前缀可保留）
        nbytes = 0
        for i in range(8):
            if ((got >> (8 * i)) & 0xFF) != ((tgt >> (8 * i)) & 0xFF):
                nbytes = i + 1
        info.update({"target": "0x%x" % tgt, "bytes_to_overwrite": nbytes,
                     "partial_overwrite_ok": nbytes <= 2,
                     "payload_hint": "发送 %d 字节覆盖 GOT[%s] 低 %d 字节 → %s" % (nbytes, a.symbol, nbytes, a.target),
                     "note": "2 字节以内通常可只发一次 write；超过 2 字节需要先泄露再整地址覆写"})
        info["verdict"] = "partial" if nbytes <= 2 else "full_overwrite"
    else:
        info["verdict"] = "info_only"
        info["note"] = "加 --target 0x... 计算部分覆写字节数"
    if elf["got"] is None:
        info["warning"] = "没找到 .got.plt / .got 节（可能 FULL RELRO）"
    if a.json:
        print(json.dumps(info, ensure_ascii=False, indent=1))
    else:
        print("[got_plan] %s GOT[%s] = %s（reloc %s）" % (a.file, a.symbol, info["got_slot"], info["reloc_type"]))
        if a.target:
            print("  目标 %s：需覆写 %d 字节（%s）" % (info["target"], info["bytes_to_overwrite"], info["verdict"]))
            print("  %s" % info["payload_hint"])
        else:
            print("  %s" % info["note"])
        if info.get("warning"):
            print("  [!] %s" % info["warning"])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)