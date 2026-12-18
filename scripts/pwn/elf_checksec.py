#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""elf_checksec.py — ELF 保护检查（CTFkit · Pwn 首批 5 个原创示范之一）

不依赖第三方库，自己解析 ELF32/ELF64（Little/Big Endian 均可）：
  Arch / RELRO（No / Partial / Full）/ Stack Canary / NX / PIE / Fortify（FORTIFY_SOURCE 迹象）
另外打印 ELF 类型（ET_EXEC/ET_DYN/ET_REL）、入口地址、程序头里的 GNU_STACK / GNU_RELRO 情况。

用法示例：
    python scripts/pwn/elf_checksec.py --file ./chall
    python scripts/pwn/elf_checksec.py --file ./chall --json
"""
import argparse
import json
import os
import struct
import sys

EI_CLASS = {1: 32, 2: 64}
EI_DATA = {1: "<", 2: ">"}
E_TYPE = {0: "ET_NONE", 1: "ET_REL(目标文件)", 2: "ET_EXEC(固定地址可执行)", 3: "ET_DYN(共享库/PIE)", 4: "ET_CORE"}
E_MACHINE = {3: "x86", 8: "MIPS", 40: "ARM", 62: "amd64", 183: "aarch64", 243: "RISC-V"}
PT_LOAD, PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO = 1, 2, 0x6474E551, 0x6474E552
PF_X, PF_W, PF_R = 1, 2, 4
DT_NULL, DT_NEEDED, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 0, 1, 5, 6, 10, 11, 24, 30, 0x6FFFFFFB
SHT_STRTAB = 3
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1


class Elf:
    def __init__(self, data: bytes):
        if len(data) < 64 or data[:4] != b"\x7fELF":
            raise ValueError("不是 ELF 文件（魔数不是 \\x7fELF）")
        self.data = data
        self.bits = EI_CLASS.get(data[4])
        self.endian = EI_DATA.get(data[5])
        if self.bits is None or self.endian is None:
            raise ValueError("不认识的 ELF class/data 编码")
        e = self.endian
        if self.bits == 64:
            (_ident, self.e_type, self.e_machine, self.e_version, self.e_entry, self.e_phoff, self.e_shoff,
             self.e_flags, self.e_ehsize, self.e_phentsize, self.e_phnum, self.e_shentsize, self.e_shnum,
             self.e_shstrndx) = struct.unpack(e + "16sHHIQQQIHHHHHH", data[:64])
        else:
            (_ident, self.e_type, self.e_machine, self.e_version, self.e_entry, self.e_phoff, self.e_shoff,
             self.e_flags, self.e_ehsize, self.e_phentsize, self.e_phnum, self.e_shentsize, self.e_shnum,
             self.e_shstrndx) = struct.unpack(e + "16sHHIIIIIHHHHHH", data[:52])
        self.phdrs = self._phdrs()
        self.shdrs = self._shdrs()

    def _phdrs(self):
        out = []
        if not self.e_phoff or not self.e_phnum:
            return out
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            if off + self.e_phentsize > len(self.data):
                break
            if self.bits == 64:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack(self.endian + "IIQQQQQQ", self.data[off:off + 56])
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack(self.endian + "IIIIIIII", self.data[off:off + 32])
            out.append({"type": p_type, "flags": p_flags, "offset": p_offset, "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz})
        return out

    def _shdrs(self):
        out = []
        if not self.e_shoff or not self.e_shnum:
            return out
        for i in range(self.e_shnum):
            off = self.e_shoff + i * self.e_shentsize
            if off + self.e_shentsize > len(self.data):
                break
            if self.bits == 64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack(self.endian + "IIQQQQIIQQ", self.data[off:off + 64])
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack(self.endian + "IIIIIIIIII", self.data[off:off + 40])
            out.append({"name_off": sh_name, "type": sh_type, "offset": sh_offset, "size": sh_size, "link": sh_link, "entsize": sh_entsize})
        return out

    def section_names(self):
        if not self.shdrs or self.e_shstrndx >= len(self.shdrs):
            return {}
        st = self.shdrs[self.e_shstrndx]
        blob = self.data[st["offset"]:st["offset"] + st["size"]]
        names = {}
        for i, sh in enumerate(self.shdrs):
            end = blob.find(b"\x00", sh["name_off"])
            names[i] = blob[sh["name_off"]:end if end >= 0 else None].decode("latin1", "replace")
        return names

    def vaddr_to_off(self, vaddr: int):
        for p in self.phdrs:
            if p["type"] == PT_LOAD and p["vaddr"] <= vaddr < p["vaddr"] + p["filesz"]:
                return p["offset"] + (vaddr - p["vaddr"])
        return None

    def dynsym_names(self):
        """优先用节头里的 .dynsym/.dynstr；没有节头（被 strip 掉节表）就从 PT_DYNAMIC 走 vaddr 翻译。"""
        names = []
        # 路径 1：节头
        sn = self.section_names()
        for i, sh in enumerate(self.shdrs):
            if sn.get(i) == ".dynsym":
                st = self.shdrs[sh["link"]]
                strtab = self.data[st["offset"]:st["offset"] + st["size"]]
                names += self._read_syms(sh["offset"], sh["size"], sh["entsize"], strtab)
                return names, "sections"
        # 路径 2：PT_DYNAMIC
        dyn = next((p for p in self.phdrs if p["type"] == PT_DYNAMIC), None)
        if not dyn:
            return names, "none"
        dt = {}
        entsize = 16 if self.bits == 64 else 8
        fmt = self.endian + ("qQ" if self.bits == 64 else "iI")
        off = dyn["offset"]
        while off + entsize <= len(self.data) and off + entsize <= dyn["offset"] + dyn["filesz"]:
            tag, val = struct.unpack(fmt, self.data[off:off + entsize])
            off += entsize
            if tag == DT_NULL:
                break
            dt.setdefault(tag, val)
        if DT_SYMTAB not in dt or DT_STRTAB not in dt:
            return names, "dynamic(缺 SYMTAB/STRTAB)"
        sym_off = self.vaddr_to_off(dt[DT_SYMTAB])
        str_off = self.vaddr_to_off(dt[DT_STRTAB])
        if sym_off is None or str_off is None:
            return names, "dynamic(vaddr 翻译失败)"
        strtab = self.data[str_off:str_off + dt.get(DT_STRSZ, 4096)]
        # 不知道符号表长度：从 DT_SYMTAB 一直读到 DT_STRTAB 之前（按 symtab 在前、strtab 在后的常见布局）
        size = max(0, str_off - sym_off) if str_off > sym_off else 4096
        names += self._read_syms(sym_off, min(size, 65536), dt.get(DT_SYMENT, entsize), strtab)
        return names, "dynamic"

    def _read_syms(self, offset, size, entsize, strtab):
        out = []
        entsize = entsize or (24 if self.bits == 64 else 16)
        n = min(size // entsize if entsize else 0, 20000)
        for i in range(n):
            p = offset + i * entsize
            if p + entsize > len(self.data):
                break
            if self.bits == 64:
                st_name = struct.unpack(self.endian + "I", self.data[p:p + 4])[0]
            else:
                st_name = struct.unpack(self.endian + "I", self.data[p:p + 4])[0]
            if st_name and st_name < len(strtab):
                end = strtab.find(b"\x00", st_name)
                out.append(strtab[st_name:end if end >= 0 else None].decode("latin1", "replace"))
        return out


def analyze(data: bytes):
    elf = Elf(data)
    names, sym_src = elf.dynsym_names()
    nset = set(names)
    relro_ph = any(p["type"] == PT_GNU_RELRO for p in elf.phdrs)
    stack_ph = next((p for p in elf.phdrs if p["type"] == PT_GNU_STACK), None)
    # NX：GNU_STACK 可写但不可执行 → NX enabled；可执行或没有该段 → NX disabled
    if stack_ph is None:
        nx = False
        nx_note = "没有 PT_GNU_STACK（内核默认给可执行栈）"
    else:
        nx = (stack_ph["flags"] & PF_X) == 0
        nx_note = "GNU_STACK=%s" % ("RW" if nx else "RWE(可执行)")
    # RELRO 全量判断：有 PT_GNU_RELRO 且 dynamic 里有 BIND_NOW
    dyn = next((p for p in elf.phdrs if p["type"] == PT_DYNAMIC), None)
    bind_now = False
    if dyn:
        entsize = 16 if elf.bits == 64 else 8
        fmt = elf.endian + ("qQ" if elf.bits == 64 else "iI")
        off = dyn["offset"]
        while off + entsize <= len(data) and off + entsize <= dyn["offset"] + dyn["filesz"]:
            tag, val = struct.unpack(fmt, data[off:off + entsize])
            off += entsize
            if tag == DT_NULL:
                break
            if tag == DT_BIND_NOW or (tag == DT_FLAGS and (val & DF_BIND_NOW)) or (tag == DT_FLAGS_1 and (val & DF_1_NOW)):
                bind_now = True
    if relro_ph and bind_now:
        relro = "Full RELRO"
    elif relro_ph:
        relro = "Partial RELRO"
    else:
        relro = "No RELRO"
    canary = "__stack_chk_fail" in nset
    fortify = any(n.endswith("_chk") for n in nset)
    pie = elf.e_type == 3
    arch = E_MACHINE.get(elf.e_machine, str(elf.e_machine))
    return {
        "ok": True,
        "bits": elf.bits, "endian": "little" if elf.endian == "<" else "big", "arch": arch,
        "type": E_TYPE.get(elf.e_type, str(elf.e_type)), "entry": hex(elf.e_entry),
        "relro": relro, "nx": nx, "nx_note": nx_note, "canary": canary, "pie": pie, "fortify": fortify,
        "symbols_source": sym_src, "symbols_scanned": len(names),
        "phdrs": [{"type": hex(p["type"]), "flags": p["flags"], "vaddr": hex(p["vaddr"]), "memsz": p["memsz"]} for p in elf.phdrs],
    }


def main():
    ap = argparse.ArgumentParser(description="ELF 保护检查（自解析 ELF32/64：RELRO / Canary / NX / PIE / Fortify）",
                                 epilog="示例: elf_checksec.py --file ./chall")
    ap.add_argument("--file", required=True, help="ELF 文件路径")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()
    if not os.path.isfile(a.file):
        print("[!] 文件不存在: %s" % a.file, file=sys.stderr)
        return 2
    data = open(a.file, "rb").read()
    try:
        r = analyze(data)
    except ValueError as ex:
        print("[!] %s" % ex, file=sys.stderr)
        return 2
    lines = [
        "[文件] %s（%d 字节）" % (os.path.basename(a.file), len(data)),
        "[架构] %s %d 位 %s，类型 %s，入口 %s" % (r["arch"], r["bits"], r["endian"], r["type"], r["entry"]),
        "[保护]",
        "  RELRO  : %s" % r["relro"],
        "  Canary : %s" % ("Canary found" if r["canary"] else "No canary found"),
        "  NX     : %s（%s）" % ("NX enabled" if r["nx"] else "NX disabled", r["nx_note"]),
        "  PIE    : %s" % ("PIE enabled" if r["pie"] else "No PIE"),
        "  Fortify: %s" % ("Yes（发现 *_chk 符号）" if r["fortify"] else "No"),
        "[符号] 读了 %d 个动态符号（来源：%s）" % (r["symbols_scanned"], r["symbols_source"]),
    ]
    print(json.dumps(r, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())