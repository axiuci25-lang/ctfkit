#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hex_patch.py —— 字节级打补丁（改一条跳转、NOP 一段、改个常量）。

逆向里"改一下试试"是最常用的验证手段：
  * 把条件跳转反过来（je -> jne），看程序走另一条路；
  * 把校验函数开头改成 xor eax,eax; ret，直接返回 0；
  * 把一个魔法数字改掉，绕过比较。

安全设计：
  * 默认先备份（副本名 文件名.bak），**原始字节一定可恢复**；
  * --dry-run 只打印"将要改成什么"，不落盘；
  * 改完立刻回读校验，不一致就报错。

示例：
  python hex_patch.py app.exe --off 0x1234 --hex "90 90 90 90"
  python hex_patch.py app.exe --off 0x1234 --ascii "XXXX"
  python hex_patch.py app.exe --off 0x1234 --hex "eb" --dry-run
"""
import os
import shutil
import struct
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass



def parse_hex(s):
    return bytes(int(x, 16) for x in s.replace(",", " ").split())


def hexdump(data, off, span=32):
    lo = max(0, off - span)
    hi = min(len(data), off + span)
    out = []
    for p in range(lo, hi, 16):
        chunk = data[p:p + 16]
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        mark = ">>" if p <= off < p + 16 else "  "
        out.append("%s %08x  %-47s  %s" % (mark, p, " ".join("%02x" % b for b in chunk), txt))
    return "\n".join(out)


def rva_to_off(data, rva):
    e = struct.unpack("<I", data[0x3C:0x40])[0]
    coff = e + 4
    nsec = struct.unpack("<H", data[coff + 2:coff + 4])[0]
    opt_size = struct.unpack("<H", data[coff + 16:coff + 18])[0]
    so = coff + 20 + opt_size
    for i in range(nsec):
        b = data[so + i * 40: so + (i + 1) * 40]
        vsize, vaddr, rsize, raddr = struct.unpack("<IIII", b[8:24])
        if vaddr <= rva < vaddr + max(vsize, rsize) and rva - vaddr < rsize:
            return raddr + rva - vaddr
    return None


def main():
    if len(sys.argv) < 3:
        print("用法: python hex_patch.py <文件> --off 0x1234 --hex \"90 90\" | --ascii 文本")
        print("      加 --rva 表示给的是 RVA；加 --dry-run 只看不改")
        return
    path = sys.argv[1]
    if "--off" not in sys.argv:
        print("[!] 缺少 --off（文件偏移）或 --rva")
        return
    dry = "--dry-run" in sys.argv
    if "--rva" in sys.argv:
        rva = int(sys.argv[sys.argv.index("--rva") + 1], 16)
    else:
        rva = int(sys.argv[sys.argv.index("--off") + 1], 16)

    if "--hex" in sys.argv:
        new = parse_hex(sys.argv[sys.argv.index("--hex") + 1])
    elif "--ascii" in sys.argv:
        new = sys.argv[sys.argv.index("--ascii") + 1].encode("latin-1")
    else:
        print("[!] 需要 --hex 或 --ascii 指定要写入的内容")
        return

    data = bytearray(open(path, "rb").read())
    off = rva_to_off(bytes(data), rva) if "--rva" in sys.argv else rva
    if off is None:
        print("[!] RVA 0x%x 落不到任何节里" % rva)
        return
    if off + len(new) > len(data):
        print("[!] 写入越界：off 0x%x + 长度 %d > 文件大小 %d" % (off, len(new), len(data)))
        return

    old = bytes(data[off:off + len(new)])
    print("[*] 文件 %s  大小 %d" % (path, len(data)))
    print("[*] 写入位置 文件偏移 0x%x%s，长度 %d"
          % (off, "（由 RVA 0x%x 换算）" % rva if "--rva" in sys.argv else "", len(new)))
    print("\n[改动前]")
    print(hexdump(bytes(data), off))
    print("\n[字节对照]")
    print("  原: %s" % " ".join("%02x" % b for b in old))
    print("  新: %s" % " ".join("%02x" % b for b in new))

    if dry:
        print("\n[--dry-run] 没有写入任何东西。去掉这个参数才真正生效。")
        return

    bak = path + ".bak"
    if not os.path.exists(bak):
        shutil.copyfile(path, bak)
        print("\n[备份] %s" % bak)
    else:
        print("\n[备份] %s 已存在，本次不覆盖（保留最早的原始副本）" % bak)

    data[off:off + len(new)] = new
    open(path, "wb").write(bytes(data))

    check = open(path, "rb").read()
    if check[off:off + len(new)] != new:
        print("[!] 回读校验失败，文件可能已被写坏，用 %s 恢复" % bak)
        return
    print("[改动后]")
    print(hexdump(check, off))
    print("\n[+] 已写入并校验通过。要撤销：把 %s 复制回 %s" % (bak, path))


if __name__ == "__main__":
    main()
