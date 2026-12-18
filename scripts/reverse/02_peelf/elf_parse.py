#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""elf_parse.py -- 只用标准库读 ELF 头、程序头、节表。

用法:
    python elf_parse.py ./目标文件
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import struct
import sys

ETYPE = {0: "NONE", 1: "REL (可重定位目标文件)", 2: "EXEC (可执行)",
         3: "DYN (共享库 / PIE)", 4: "CORE (核心转储)"}
MACH = {3: "x86", 8: "MIPS", 20: "PowerPC", 40: "ARM", 62: "x86-64",
        183: "AArch64", 243: "RISC-V"}
PTYPE = {1: "LOAD (需要映射进内存)", 2: "DYNAMIC (动态链接信息)",
         3: "INTERP (解释器路径)", 4: "NOTE", 6: "PHDR", 7: "TLS",
         0x6474e551: "GNU_STACK", 0x6474e552: "GNU_RELRO"}


def main():
    if len(sys.argv) < 2:
        print("用法: python elf_parse.py <文件>")
        return
    path = sys.argv[1]
    b = open(path, "rb").read()
    if b[:4] != b"\x7fELF":
        print("不是 ELF:前四字节是", b[:4].hex(" "))
        return

    is64 = b[4] == 2
    endian = "<" if b[5] == 1 else ">"
    if endian == ">":
        print("[注意] 这是大端 ELF,常见于 MIPS/PowerPC,不是 x86")

    def u16(o):
        return struct.unpack_from(endian + "H", b, o)[0]

    def u32(o):
        return struct.unpack_from(endian + "I", b, o)[0]

    def u64(o):
        return struct.unpack_from(endian + "Q", b, o)[0]

    etype = u16(0x10)
    machine = u16(0x12)
    if is64:
        entry = u64(0x18)
        phoff = u64(0x20)
        shoff = u64(0x28)
        phentsize, phnum = u16(0x36), u16(0x38)
        shentsize, shnum, shstrndx = u16(0x3A), u16(0x3C), u16(0x3E)
    else:
        entry = u32(0x18)
        phoff = u32(0x1C)
        shoff = u32(0x20)
        phentsize, phnum = u16(0x2A), u16(0x2C)
        shentsize, shnum, shstrndx = u16(0x2E), u16(0x30), u16(0x32)

    print("=" * 62)
    print("文件    :", path, " 大小:", len(b))
    print("位数    :", "64 位" if is64 else "32 位",
          " 字节序:", "小端" if endian == "<" else "大端")
    print("类型    :", ETYPE.get(etype, "未知 %d" % etype))
    print("架构    :", MACH.get(machine, "未知 %d" % machine))
    print("入口地址:", "0x%X" % entry)
    print("程序头  :", phnum, "个  节表:", shnum, "个")

    # 先取出节名字符串表
    strtab = b""
    if shnum and shstrndx < shnum:
        so = shoff + shstrndx * shentsize
        st_off = u64(so + 0x18) if is64 else u32(so + 0x10)
        st_size = u64(so + 0x20) if is64 else u32(so + 0x14)
        strtab = b[st_off:st_off + st_size]

    def secname(nameoff):
        if not strtab or nameoff == 0:
            return ""
        end = strtab.find(b"\0", nameoff)
        return strtab[nameoff:end].decode("latin-1", "replace")

    print("\n--- 节表 ---")
    print("%-20s %10s %10s %10s %8s" % ("名称", "虚拟地址", "文件偏移", "大小", "类型"))
    for i in range(shnum):
        p = shoff + i * shentsize
        if p + shentsize > len(b):
            print("  [警告] 节表越界")
            break
        nm = u32(p)
        st = u32(p + 4)
        if is64:
            addr = u64(p + 0x10); off = u64(p + 0x18); size = u64(p + 0x20)
        else:
            addr = u32(p + 0x0C); off = u32(p + 0x10); size = u32(p + 0x14)
        name = secname(nm)
        if name or size:
            print("%-20s %10X %10X %10X %8d" % (name or "(无名)", addr, off, size, st))

    print("\n--- 程序头 ---")
    for i in range(phnum):
        p = phoff + i * phentsize
        if p + phentsize > len(b):
            break
        pt = u32(p)
        if is64:
            flags = u32(p + 4); off = u64(p + 8); vaddr = u64(p + 0x10)
            filesz = u64(p + 0x20); memsz = u64(p + 0x28)
        else:
            off = u32(p + 4); vaddr = u32(p + 8)
            filesz = u32(p + 0x10); memsz = u32(p + 0x14); flags = u32(p + 0x18)
        f = ("R" if flags & 4 else "-") + ("W" if flags & 2 else "-") + ("X" if flags & 1 else "-")
        print("  [%d] %-26s off=0x%-8X vaddr=0x%-10X filesz=%-8d memsz=%-8d %s"
              % (i, PTYPE.get(pt, "0x%X" % pt), off, vaddr, filesz, memsz, f))

    # 解释器路径:静态/动态链接的判定
    for i in range(phnum):
        p = phoff + i * phentsize
        if u32(p) == 3:
            off = u64(p + 8) if is64 else u32(p + 4)
            filesz = u64(p + 0x20) if is64 else u32(p + 0x10)
            print("\n动态解释器:", b[off:off + filesz].rstrip(b"\0").decode("latin-1", "replace"))


if __name__ == "__main__":
    main()
