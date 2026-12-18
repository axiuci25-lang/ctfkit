#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""archive_probe.py —— 压缩包体检（zip 为主，兼顾 rar/7z/gz/tar）。

CTF 的压缩包题几乎只在三处设卡：
  1) 密码：真加密（要爆破/已知明文）还是伪加密（改标志位就能解）；
  2) 藏东西：包注释、条目注释、文件名、extra 字段里的隐藏条目；
  3) 嵌套：解出来还是压缩包，一层套一层。

示例：
  python archive_probe.py secret.zip
"""
import binascii
import os
import struct
import sys
import zipfile

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass



def probe_zip(path):
    data = open(path, "rb").read()
    print("[*] ZIP %s  %d 字节" % (path, len(data)))
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        print("\n[条目] %d 个" % len(infos))
        print("  %-38s %8s %8s %10s %5s %6s" % ("名称", "压缩后", "原始", "CRC", "加密", "标志"))
        for i in infos:
            enc = bool(i.flag_bits & 0x1)
            name = i.filename if len(i.filename) <= 38 else i.filename[:35] + "..."
            print("  %-38s %8d %8d %10s %5s 0x%04x"
                  % (name, i.compress_size, i.file_size, "%08x" % i.CRC,
                     "是" if enc else "否", i.flag_bits))
            if i.comment:
                print("       ^ 条目注释: %r" % i.comment)
        print("\n[注释] 包注释: %r" % (z.comment or b""))

        print("\n[伪加密检测]")
        fake = 0
        p = 0
        while True:
            p = data.find(b"PK\x03\x04", p)
            if p < 0 or p + 8 > len(data):
                break
            lflag = struct.unpack("<H", data[p + 6:p + 8])[0]
            for i in infos:
                if i.header_offset == p:
                    if bool(lflag & 1) != bool(i.flag_bits & 1):
                        fake += 1
                        print("    [!] %s 本地头 0x%04x / 中央目录 0x%04x 不一致（伪加密）"
                              % (i.filename, lflag, i.flag_bits))
                    break
            p += 4
        if not fake:
            print("    未发现标志位不一致")
        print("    [提示] 伪加密处理：把本地头与中央目录的标志位最低位都清零即可解出")

        cdr = data.find(b"PK\x05\x06")
        if cdr >= 0 and cdr + 22 <= len(data):
            clen = struct.unpack("<H", data[cdr + 20:cdr + 22])[0]
            tail_start = cdr + 22 + clen
            rest = len(data) - tail_start
            if rest > 0:
                print("\n[尾附] 中央目录之后还有 %d 字节" % rest)
                print("    开头 64 字节: %s"
                      % binascii.hexlify(data[tail_start:tail_start + 64]).decode())

        inner = [i.filename for i in infos if i.filename.lower().endswith(
            (".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz"))]
        if inner:
            print("\n[嵌套] 包内还有压缩包：%s" % inner)


def probe_other(path):
    data = open(path, "rb").read(512)
    print("[*] %s  %d 字节" % (path, os.path.getsize(path)))
    if data[:4] == b"Rar!":
        print("[RAR] 用 unrar x / 7z x 处理；本脚本只做识别")
    elif data[:6] == b"7z\xbc\xaf\x27\x1c":
        print("[7Z] 用 py7zr 或 7z x 解")
    elif data[:2] == b"\x1f\x8b":
        print("[GZIP] 单文件压缩，用 gzip -d 或 zlib 解")
    elif data[257:262] == b"ustar":
        print("[TAR] 无压缩，直接 tar -xf")
    else:
        print("[?] 未识别为常见压缩格式，先跑 01_filesig/magic_sniff.py")


def main():
    if len(sys.argv) < 2:
        print("用法: python archive_probe.py <压缩包>")
        return
    path = sys.argv[1]
    head = open(path, "rb").read(4)
    if head in (b"PK\x03\x04", b"PK\x05\x06"):
        probe_zip(path)
    else:
        probe_other(path)


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
