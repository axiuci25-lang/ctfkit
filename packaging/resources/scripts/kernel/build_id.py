#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_id.py — 提取 ELF 的 GNU build-id（找对应 vmlinux/debuginfo 的「指纹」）（CTFkit · 内核 kernel 原创 · 第 17 轮）

内核 pwn 拿到驱动/内核镜像常要匹配「同一构建」的 vmlinux 符号：ELF 的 PT_NOTE 里名字 "GNU"、类型 3(NT_GNU_BUILD_ID) 的
note 就是 build-id（40 位十六进制）。本工具遍历 PT_NOTE 输出 build-id 与其它 note 名字摘要；
给的若是 .ko / 驱动，也能从 /usr/lib/debug/.build-id/xx/yyyy.debug 路线去找带符号的调试文件。

用法示例：
    python scripts/kernel/build_id.py --file vuln.ko
    python scripts/kernel/build_id.py --file vmlinux --json
"""
import argparse
import json
import os
import struct
import sys

PT_NOTE = 4


def align4(x):
    return (x + 3) & ~3


def main():
    ap = argparse.ArgumentParser(description="提取 ELF PT_NOTE 里的 GNU build-id（匹配 vmlinux/debuginfo 用）",
                                 epilog="示例: build_id.py --file vuln.ko --json")
    ap.add_argument("--file", required=True, help="ELF 文件（vmlinux / .ko / 可执行文件）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
        if len(data) < 64 or data[:4] != b"\x7fELF":
            raise ValueError("不是 ELF 文件")
        cls, en_b = data[4], data[5]
        en = "<" if en_b == 1 else ">"
        if cls == 2:
            phoff = struct.unpack(en + "Q", data[0x20:0x28])[0]
            phent, phnum = struct.unpack(en + "HH", data[0x36:0x3A])
        elif cls == 1:
            phoff = struct.unpack(en + "I", data[0x1C:0x20])[0]
            phent, phnum = struct.unpack(en + "HH", data[0x2A:0x2E])
        else:
            raise ValueError("未知 ELF class")
        build_id, notes = "", []
        for i in range(phnum):
            off = phoff + i * phent
            if cls == 2:
                if off + 40 > len(data):
                    break
                p_type, _fl, p_offset, _va, _pa, p_filesz = struct.unpack(en + "IIQQQQ", data[off:off + 40])
            else:
                if off + 20 > len(data):
                    break
                p_type, p_offset, _va, _pa, p_filesz = struct.unpack(en + "IIIII", data[off:off + 20])
            if p_type != PT_NOTE:
                continue
            pos, end = p_offset, min(p_offset + p_filesz, len(data))
            while pos + 12 <= end:
                namesz, descsz, ntype = struct.unpack(en + "III", data[pos:pos + 12])
                nstart = pos + 12
                name = data[nstart:nstart + namesz].rstrip(b"\x00").decode("latin-1", "replace")
                dstart = nstart + align4(namesz)
                desc = data[dstart:dstart + descsz]
                pos = dstart + align4(descsz)
                notes.append({"name": name, "type": ntype, "desc_size": descsz})
                if name == "GNU" and ntype == 3 and desc and not build_id:
                    build_id = desc.hex()
    except Exception as e:
        return fail("解析失败: %s" % e)
    log = ["[build-id] %s | ELF%d | note %d 条" % (os.path.basename(a.file), cls * 32, len(notes))]
    if build_id:
        log.append("  GNU build-id : %s" % build_id)
        if len(build_id) >= 4:
            log.append("  调试文件路径 : /usr/lib/debug/.build-id/%s/%s.debug" % (build_id[:2], build_id[2:]))
        log.append("  用途: 拿这个 id 去匹配同一次构建的 vmlinux / vmlinux.debug 的符号表")
    else:
        log.append("  （没找到 GNU build-id note；文件可能被 strip 掉 notes 或不是 GNU 工具链产物）")
    for n in notes[:8]:
        log.append("  note: name=%-10s type=%-4d size=%d" % (n["name"] or "-", n["type"], n["desc_size"]))
    payload = {"ok": True, "found": bool(build_id), "build_id": build_id, "notes": notes[:12]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())