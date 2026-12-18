#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rva_convert.py -- PE 三种地址互相换算:文件偏移(File Offset) / RVA / VA。

新手最容易死在这里:静态分析看到的地址,粘贴到调试器里跳错了地方。

用法:
    python rva_convert.py app.exe --rva 0x1234      # RVA   -> 文件偏移 + VA
    python rva_convert.py app.exe --off 0x400       # 偏移  -> RVA + VA
    python rva_convert.py app.exe --va 0x140001234  # VA    -> RVA + 偏移
    python rva_convert.py app.exe --list            # 只打印节表映射
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import struct
import sys


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def load_pe(path):
    b = open(path, "rb").read()
    lfanew = u32(b, 0x3C)
    coff = lfanew + 4
    nsec = u16(b, coff + 2)
    optsz = u16(b, coff + 16)
    opt = coff + 20
    plus = u16(b, opt) == 0x20B
    imagebase = u64(b, opt + 24) if plus else u32(b, opt + 28)
    align_file = u32(b, opt + 36)
    secs = []
    sh = opt + optsz
    for i in range(nsec):
        p = sh + i * 40
        name = b[p:p + 8].rstrip(b"\0").decode("latin-1")
        va = u32(b, p + 12)
        vsz = u32(b, p + 8)
        rsz = u32(b, p + 16)
        roff = u32(b, p + 20)
        secs.append({"name": name, "va": va, "vsz": vsz, "rsz": rsz, "roff": roff})
    return b, imagebase, align_file, secs


def rva2off(rva, secs, align_file):
    for s in secs:
        span = max(s["vsz"], s["rsz"])
        if s["va"] <= rva < s["va"] + span:
            delta = rva - s["va"]
            if delta >= s["rsz"]:
                return None, s  # 落在节的"未初始化区",文件里没有对应字节
            return s["roff"] + delta, s
    # 不在任何节里:如果 rva 小于第一个节的起点,通常头部区域是按文件对齐线性对应的
    return rva if rva < align_file else None, None


def off2rva(off, secs):
    for s in secs:
        if s["roff"] <= off < s["roff"] + s["rsz"]:
            return s["va"] + (off - s["roff"]), s
    return off, None


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    path = sys.argv[1]
    _, imagebase, align_file, secs = load_pe(path)

    if "--list" in sys.argv:
        print("镜像基址 0x%X  文件对齐 0x%X\n" % (imagebase, align_file))
        print("%-10s %10s %10s %10s %10s" % ("节", "RVA起点", "虚拟大小", "文件偏移", "文件大小"))
        for s in secs:
            print("%-10s %10X %10X %10X %10X" %
                  (s["name"], s["va"], s["vsz"], s["roff"], s["rsz"]))
        print("\nVA = RVA + 0x%X" % imagebase)
        return

    def getval(flag):
        for i, a in enumerate(sys.argv):
            if a == flag and i + 1 < len(sys.argv):
                return int(sys.argv[i + 1], 0)
        return None

    rva, off, va = getval("--rva"), getval("--off"), getval("--va")
    if rva is not None:
        o, s = rva2off(rva, secs, align_file)
        print("RVA 0x%X" % rva)
        print("  所在节 :", (s["name"] if s else "头部/不属于任何节"))
        print("  文件偏移:", ("0x%X" % o) if o is not None else "该地址在内存中有、文件里没有(未初始化数据)")
        print("  运行时VA: 0x%X" % (imagebase + rva))
    elif off is not None:
        r, s = off2rva(off, secs)
        print("文件偏移 0x%X" % off)
        print("  所在节 :", (s["name"] if s else "头部/不属于任何节"))
        print("  RVA    : 0x%X" % r)
        print("  运行时VA: 0x%X" % (imagebase + r))
    elif va is not None:
        r = va - imagebase
        o, s = rva2off(r, secs, align_file)
        print("VA 0x%X" % va)
        print("  RVA    : 0x%X" % r)
        print("  文件偏移:", ("0x%X" % o) if o is not None else "无(未初始化数据)")
        print("  所在节 :", (s["name"] if s else "头部"))
    else:
        print("没给地址。用 --rva / --off / --va 其中一个,或 --list 看节表。\n")
        print(__doc__)


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
