#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ext_mismatch.py -- 批量检查'扩展名和真实类型是否一致'。

真实类型由文件头(魔数)决定,扩展名只是人类起的名字。
恶意样本/CTF 附件最常见的伪装手法就是改扩展名。

用法:
    python ext_mismatch.py C:\\samples
    python ext_mismatch.py C:\\samples --all     # 连一致的一起打印
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import os
import sys

# 魔数 -> (类型名, 该类型允许的扩展名集合)
TABLE = [
    ("4D5A", "PE", {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".efi"}),
    ("7F454C46", "ELF", {".elf", ".so", ".o", ".bin", ""}),
    ("504B0304", "ZIP", {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".epub", ".whl"}),
    ("526172211A07", "RAR", {".rar"}),
    ("377ABCAF271C", "7Z", {".7z"}),
    ("1F8B08", "GZIP", {".gz", ".tgz"}),
    ("89504E470D0A1A0A", "PNG", {".png"}),
    ("FFD8FF", "JPEG", {".jpg", ".jpeg", ".jpe"}),
    ("47494638", "GIF", {".gif"}),
    ("424D", "BMP", {".bmp"}),
    ("25504446", "PDF", {".pdf"}),
    ("D0CF11E0A1B11AE1", "OLE2", {".doc", ".xls", ".ppt", ".msi", ".msg"}),
    ("7B5C727466", "RTF", {".rtf"}),
]


def guess(path):
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except OSError as e:
        return None, str(e)
    for hexm, name, exts in TABLE:
        if head[:len(bytes.fromhex(hexm))] == bytes.fromhex(hexm):
            return (name, exts), None
    return None, None


def main():
    if len(sys.argv) < 2:
        print("用法: python ext_mismatch.py <目录> [--all]")
        return
    root = sys.argv[1]
    show_all = "--all" in sys.argv
    total = bad = unknown = 0
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            total += 1
            ext = os.path.splitext(fn)[1].lower()
            got, err = guess(p)
            if err:
                print("[跳过] %s  (%s)" % (p, err))
                continue
            if got is None:
                unknown += 1
                if show_all:
                    print("[未知] %s" % p)
                continue
            name, exts = got
            if ext not in exts:
                bad += 1
                print("[不符] %s\n        文件头说是 %s,扩展名却是 '%s'  (该类型合法扩展名: %s)"
                      % (p, name, ext or "(无)", " ".join(sorted(e or "(无)" for e in exts))))
            elif show_all:
                print("[一致] %s  -> %s" % (p, name))
    print("\n合计 %d 个文件: 不符 %d, 未知类型 %d" % (total, bad, unknown))


if __name__ == "__main__":
    main()
