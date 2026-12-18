#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ioctl_decode.py — Linux ioctl 命令号编解码（_IOC/_IO/_IOR/_IOW/_IOWR）（CTFkit · 内核 kernel 原创 · 第 15 轮）

内核驱动题看 `unlocked_ioctl` 的 switch (cmd) 时，cmd 常是 0x40081234 这种数。本工具按内核 _IOC 位域拆解：
  bits 30-31 dir（0=_IO 无 / 1=_IOW 写 / 2=_IOR 读 / 3=_IOWR 读写）
  bits 14-29 size（用户数据大小，最多 16383 字节）
  bits 8-13  type（魔数）
  bits 0-7   nr（序号）
两种模式：--cmd 0x40041234 解码；--dir write --type 0x12 --nr 0x34 --size 4 反向编码成宏与数值。

用法示例：
    python scripts/kernel/ioctl_decode.py --cmd 0x40041234
    python scripts/kernel/ioctl_decode.py --dir write --type 0x12 --nr 0x34 --size 4 --json
"""
import argparse
import json
import sys

DIRS = {0: "IO", 1: "IOW", 2: "IOR", 3: "IOWR"}
DIR_NAMES = {0: "_IO(无方向)", 1: "_IOW(write 用户→内核)", 2: "_IOR(read 内核→用户)", 3: "_IOWR(read|write)"}


def encode(dir_, type_, nr, size):
    return ((dir_ & 3) << 30) | ((size & 0x3FFF) << 16) | ((type_ & 0xFF) << 8) | (nr & 0xFF)


def macro_text(dir_, type_, nr, size):
    if dir_ == 0:
        return "_IO(0x%02x, 0x%02x)" % (type_, nr)
    return "_%s(0x%02x, 0x%02x, %d)" % (DIRS[dir_], type_, nr, size)


def main():
    ap = argparse.ArgumentParser(description="Linux ioctl 命令号编解码（_IO/_IOR/_IOW/_IOWR 位域）",
                                 epilog="示例: ioctl_decode.py --cmd 0x40041234 --json")
    ap.add_argument("--cmd", default="", help="解码模式：cmd 数值（如 0x40041234）")
    ap.add_argument("--dir", default="none", choices=["none", "write", "read", "rw"], help="编码模式：方向（none/write/read/rw）")
    ap.add_argument("--type", dest="type_", default="", help="编码模式：type 魔数（0x00-0xFF）")
    ap.add_argument("--nr", default="", help="编码模式：nr 序号（0x00-0xFF）")
    ap.add_argument("--size", default="0", help="编码模式：数据大小字节数（0-16383）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if a.cmd:
        try:
            v = int(a.cmd, 0)
        except ValueError:
            return fail("--cmd 要是数字：十进制或 0x 十六进制，如 0x40041234")
        if not (0 <= v <= 0xFFFFFFFF):
            return fail("--cmd 超出 32 位范围")
        dir_, size, type_, nr = (v >> 30) & 3, (v >> 16) & 0x3FFF, (v >> 8) & 0xFF, v & 0xFF
        payload = {"ok": True, "mode": "decode", "cmd": "0x%08x" % v, "dir": dir_, "dir_short": DIRS[dir_],
                   "dir_name": DIR_NAMES[dir_], "size": size, "type": "0x%02x" % type_, "nr": "0x%02x" % nr,
                   "macro": macro_text(dir_, type_, nr, size)}
        log = ["[ioctl 解码] %s → dir=%s(%d) size=%d type=0x%02x nr=0x%02x" % (payload["cmd"], payload["dir_name"], dir_, size, type_, nr),
               "  宏写法: %s" % payload["macro"]]
    else:
        if not a.type_ or not a.nr:
            return fail("请给 --cmd 解码，或给 --type 与 --nr（配合 --dir/--size）编码")
        try:
            type_, nr, size = int(a.type_, 0), int(a.nr, 0), int(a.size, 0)
        except ValueError:
            return fail("--type / --nr / --size 要是数字")
        if not (0 <= type_ <= 0xFF and 0 <= nr <= 0xFF and 0 <= size <= 0x3FFF):
            return fail("范围错误：type/nr 需 0-0xFF，size 需 0-16383")
        dir_ = {"none": 0, "write": 1, "read": 2, "rw": 3}[a.dir]
        v = encode(dir_, type_, nr, size)
        payload = {"ok": True, "mode": "encode", "cmd": "0x%08x" % v, "dir": dir_, "dir_short": DIRS[dir_],
                   "dir_name": DIR_NAMES[dir_], "size": size, "type": "0x%02x" % type_, "nr": "0x%02x" % nr,
                   "macro": macro_text(dir_, type_, nr, size)}
        log = ["[ioctl 编码] %s = 0x%08x（dir=%s size=%d type=0x%02x nr=0x%02x）" % (payload["macro"], v, payload["dir_name"], size, type_, nr)]
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())