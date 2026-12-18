#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vmcoreinfo.py — 从 vmcore / crash dump ELF 的 PT_NOTE 里解析 VMCOREINFO（符号地址/内核版本/页大小）（CTFkit · 内核原创 · 第 16 轮）

vmcore（kdump 生成的 /proc/vmcore）是 ELF core，PT_NOTE 段里有一条名字为 "VMCOREINFO" 的 note：
内容是 KEY=VALUE 行文本，常含 OSRELEASE=、PAGESIZE=、SYMBOL(commit_creds)=0xffffffff…、NUMBER(phys_base)=…。
内核题给了 vmcore / dump.elf：先跑它把符号地址与内核版本抠出来（KASLR 场景直接拿到真地址）。

用法示例：
    python scripts/kernel/vmcoreinfo.py --file vmcore
    python scripts/kernel/vmcoreinfo.py --file vmcore --grep commit --json
"""
import argparse
import json
import os
import struct
import sys

PT_NOTE = 4


def align4(x):
    return (x + 3) & ~3


def parse_vmcoreinfo(data: bytes):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("不是 ELF 文件")
    cls, en_b = data[4], data[5]
    en = "<" if en_b == 1 else ">"
    if cls == 2:
        e_phoff = struct.unpack(en + "Q", data[0x20:0x28])[0]
        e_phentsize, e_phnum = struct.unpack(en + "HH", data[0x36:0x3A])
    elif cls == 1:
        e_phoff = struct.unpack(en + "I", data[0x1C:0x20])[0]
        e_phentsize, e_phnum = struct.unpack(en + "HH", data[0x2A:0x2E])
    else:
        raise ValueError("未知 ELF class")
    notes_found, desc_all = 0, []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if cls == 2:
            if off + 56 > len(data):
                break
            p_type, _fl, p_offset, _va, _pa, p_filesz = struct.unpack(en + "IIQQQQ", data[off:off + 40])
        else:
            if off + 32 > len(data):
                break
            p_type, p_offset, _va, _pa, p_filesz = struct.unpack(en + "IIIII", data[off:off + 20])
        if p_type != PT_NOTE:
            continue
        pos, end = p_offset, min(p_offset + p_filesz, len(data))
        while pos + 12 <= end:
            namesz, descsz, ntype = struct.unpack(en + "III", data[pos:pos + 12])
            nstart = pos + 12
            name = data[nstart:nstart + namesz].rstrip(b"\x00")
            dstart = nstart + align4(namesz)
            desc = data[dstart:dstart + descsz]
            pos = dstart + align4(descsz)
            notes_found += 1
            if name == b"VMCOREINFO":
                desc_all.append(desc)
    return cls, notes_found, b"\n".join(desc_all).decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser(description="解析 vmcore ELF 的 PT_NOTE/VMCOREINFO：OSRELEASE、PAGESIZE、SYMBOL(name)=addr 等",
                                 epilog="示例: vmcoreinfo.py --file vmcore --json")
    ap.add_argument("--file", required=True, help="vmcore / crash dump ELF（含 VMCOREINFO note）")
    ap.add_argument("--grep", default="", help="只看名字/键含该关键字的 SYMBOL/NUMBER（不区分大小写）")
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
        cls, notes, text = parse_vmcoreinfo(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    if not text:
        log = ["[vmcoreinfo] %s | ELF%d | note %d 条 | 没找到 VMCOREINFO note（不是 vmcore / kdump 没开 / 被裁剪）" % (os.path.basename(a.file), cls * 32, notes)]
        payload = {"ok": True, "found": False, "notes": notes, "symbols": {}, "numbers": {}, "info": {}}
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
        return 0
    info, symbols, numbers, others = {}, {}, {}, {}
    for line in text.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if k.startswith("SYMBOL(") and k.endswith(")"):
            symbols[k[7:-1]] = v
        elif k.startswith("NUMBER(") and k.endswith(")"):
            numbers[k[7:-1]] = v
        elif k.startswith(("OFFSET(", "SIZE(", "STRUCT(")):
            others[k] = v
        elif "(" not in k:
            info[k] = v
    kw = a.grep.lower()
    filt = lambda d: {k: v for k, v in d.items() if not kw or kw in k.lower()}
    symbols_f, numbers_f = filt(symbols), filt(numbers)
    log = ["[vmcoreinfo] %s | ELF%d | note %d 条 | 信息 %d 项 | SYMBOL %d 个 | NUMBER %d 个" % (
        os.path.basename(a.file), cls * 32, notes, len(info), len(symbols), len(numbers))]
    for k in ("OSRELEASE", "BUILD-ID", "PAGESIZE", "SYMBOL(init_uts_ns)", "KERNELOFFSET"):
        if k in info:
            log.append("  %s = %s" % (k, info[k]))
    for k, v in list(symbols_f.items())[:40]:
        log.append("  SYMBOL(%s) = %s" % (k, v))
    for k, v in list(numbers_f.items())[:15]:
        log.append("  NUMBER(%s) = %s" % (k, v))
    if kw and not symbols_f and not numbers_f:
        log.append("  （--grep %s 没匹配到 SYMBOL/NUMBER）" % a.grep)
    payload = {"ok": True, "found": True, "notes": notes, "info": info, "symbols": symbols_f, "numbers": numbers_f,
               "symbol_count": len(symbols), "symbols_all": symbols if not kw else {k: symbols[k] for k in symbols_f}}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())