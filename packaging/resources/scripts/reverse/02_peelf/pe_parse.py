#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pe_parse.py -- 只用标准库读 PE 结构:架构/入口点/节表/数据目录。

用法:
    python pe_parse.py notepad.exe
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import struct
import sys
import datetime

MACHINE = {0x14c: "x86 (32 位)", 0x8664: "x64 (64 位)", 0xaa64: "ARM64",
           0x1c0: "ARM", 0x1c4: "ARM Thumb-2", 0x200: "IA64"}
SUBSYS = {1: "NATIVE (驱动)", 2: "GUI (图形界面)", 3: "CONSOLE (控制台)",
          9: "WINCE", 10: "EFI 应用", 16: "BOOT 应用"}
DIR_NAME = ["导出表", "导入表", "资源", "异常表", "证书", "重定位",
            "调试信息", "架构数据", "全局指针", "TLS 表", "加载配置",
            "绑定导入", "IAT", "延迟导入", "CLR 头", "保留"]


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def perm(ch):
    s = ""
    s += "R" if ch & 0x40000000 else "-"
    s += "W" if ch & 0x80000000 else "-"
    s += "X" if ch & 0x20000000 else "-"
    return s


def main():
    if len(sys.argv) < 2:
        print("用法: python pe_parse.py <文件.exe>")
        return
    path = sys.argv[1]
    b = open(path, "rb").read()
    if b[:2] != b"MZ":
        print("不是 PE:前两字节不是 MZ,实际是", b[:2].hex(" "))
        return
    lfanew = u32(b, 0x3C)
    if b[lfanew:lfanew + 4] != b"PE\0\0":
        print("MZ 头存在但偏移 0x%X 处不是 PE\\0\\0 签名,可能是纯 DOS 程序或已损坏" % lfanew)
        return

    coff = lfanew + 4
    machine = u16(b, coff)
    nsec = u16(b, coff + 2)
    tstamp = u32(b, coff + 4)
    optsz = u16(b, coff + 16)
    chars = u16(b, coff + 18)
    opt = coff + 20
    magic = u16(b, opt)
    plus = (magic == 0x20B)

    entry = u32(b, opt + 16)
    imagebase = u64(b, opt + 24) if plus else u32(b, opt + 28)
    align_sec = u32(b, opt + 32)
    align_file = u32(b, opt + 36)
    subsys = u16(b, opt + 68)
    nrva = u32(b, opt + (108 if plus else 92))
    ddir = opt + (112 if plus else 96)

    try:
        when = datetime.datetime.utcfromtimestamp(tstamp).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, OSError):
        when = "无法解析"

    print("=" * 62)
    print("文件      :", path)
    print("大小      :", len(b), "字节")
    print("格式      : PE32+" if plus else "格式      : PE32")
    print("架构      :", MACHINE.get(machine, "未知 0x%X" % machine))
    print("节数量    :", nsec)
    print("编译时间  :", when, "  (0x%X)" % tstamp)
    print("特征标志  : 0x%04X %s" % (chars, "(DLL)" if chars & 0x2000 else "(EXE)"))
    print("镜像基址  : 0x%X" % imagebase)
    print("入口点RVA : 0x%X   -> 运行时地址 0x%X" % (entry, imagebase + entry))
    print("对齐      : 节对齐 0x%X / 文件对齐 0x%X" % (align_sec, align_file))
    print("子系统    :", SUBSYS.get(subsys, "未知 %d" % subsys))
    print("数据目录  :", nrva, "项")

    print("\n--- 节表 ---")
    print("%-10s %10s %10s %10s %10s  %s" %
          ("名称", "虚拟地址", "虚拟大小", "文件偏移", "文件大小", "权限"))
    secs = []
    sh = opt + optsz
    for i in range(nsec):
        p = sh + i * 40
        if p + 40 > len(b):
            print("  [警告] 节表越界,文件可能被截断")
            break
        name = b[p:p + 8].rstrip(b"\0").decode("latin-1")
        vsz = u32(b, p + 8)
        va = u32(b, p + 12)
        rsz = u32(b, p + 16)
        roff = u32(b, p + 20)
        ch = u32(b, p + 36)
        secs.append((name, va, vsz, roff, rsz, ch))
        print("%-10s %10X %10X %10X %10X  %s" %
              (name, va, vsz, roff, rsz, perm(ch)))

    print("\n--- 数据目录(只列非空的) ---")
    for i in range(min(nrva, 16)):
        rva = u32(b, ddir + i * 8)
        size = u32(b, ddir + i * 8 + 4)
        if rva or size:
            print("  [%2d] %-10s RVA=0x%-8X 大小=%d" % (i, DIR_NAME[i], rva, size))

    # 入口点落在哪个节里 —— 判断加壳的第一手线索
    for name, va, vsz, roff, rsz, ch in secs:
        if va <= entry < va + max(vsz, rsz):
            print("\n入口点所属节: %s  (如果是最后一个节且几乎没被引用,常见于加壳)" % name)
            break


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
