#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gadget_scan.py — 内核/二进制里常见提权 gadget 的字节模式扫描（CTFkit · 内核 kernel 原创 · 第 14 轮）

内核 ROP 常用的固定字节序列（x86-64）：
  pop rdi; ret / pop rsi; ret / pop rdx; ret / pop rcx; ret / pop rax; ret / pop rsp; ret
  swapgs; ret / iretq / mov rdi, rax; ret / mov cr4, rdi; ret（关 SMEP 那招）
在 vmlinux / 驱动 / 普通二进制里找它们的文件偏移；给 --base（ELF 载入基址/加载地址）可换算虚拟地址。
注意：这是纯字节扫描，可能命中「跨指令边界」的假 gadget，最终要用 objdump/ROPgadget 反汇编核对。

用法示例：
    python scripts/kernel/gadget_scan.py --file vmlinux --base 0xffffffff81000000
    python scripts/kernel/gadget_scan.py --file vmlinux --only "swapgs;iretq" --json
"""
import argparse
import json
import os
import sys

GADGETS = [
    ("pop rdi; ret", b"\x5f\xc3"),
    ("pop rsi; ret", b"\x5e\xc3"),
    ("pop rdx; ret", b"\x5a\xc3"),
    ("pop rcx; ret", b"\x59\xc3"),
    ("pop rax; ret", b"\x58\xc3"),
    ("pop rsp; ret", b"\x5c\xc3"),
    ("pop rbp; ret", b"\x5d\xc3"),
    ("swapgs; ret", b"\x0f\x01\xf8\xc3"),
    ("iretq", b"\x48\xcf"),
    ("mov rdi, rax; ret", b"\x48\x89\xc7\xc3"),
    ("mov cr4, rdi; ret", b"\x0f\x22\xe7\xc3"),
    ("mov rdi, rsp; ...", b"\x48\x89\xe7"),
]


def scan(data: bytes, pat: bytes, limit: int):
    out, i = [], 0
    while len(out) < limit:
        i = data.find(pat, i)
        if i < 0:
            break
        out.append(i)
        i += 1
    return out


def main():
    ap = argparse.ArgumentParser(description="扫描 x86-64 内核 ROP 常用 gadget 字节模式（pop rdi;ret / swapgs;ret / iretq …）",
                                 epilog="示例: gadget_scan.py --file vmlinux --base 0xffffffff81000000 --json")
    ap.add_argument("--file", required=True, help="vmlinux / 内核模块 / 任意二进制")
    ap.add_argument("--base", default="", help="可选：虚拟基址（十六进制，如 0xffffffff81000000），vaddr = base + offset")
    ap.add_argument("--only", default="", help="只扫名字含这些关键字的 gadget（分号分隔，如 \"swapgs;iretq\"）")
    ap.add_argument("--max", type=int, default=5, help="每个 gadget 最多列几个偏移（默认 5）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    base = None
    if a.base:
        try:
            base = int(a.base, 16)
        except ValueError:
            return fail("--base 要是十六进制数，如 0xffffffff81000000", 2)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
    except Exception as e:
        return fail("读取失败: %s" % e)
    only = [x.strip().lower() for x in a.only.split(";") if x.strip()]
    rows, log = [], ["[gadget 扫描] %s | %d 字节%s" % (os.path.basename(a.file), len(data),
                                                         (" | base=0x%x" % base) if base is not None else "")]
    total_all = 0
    for name, pat in GADGETS:
        if only and not any(k in name.lower() for k in only):
            continue
        # 先数总数（上限放大到 100000 避免无限）
        pos = scan(data, pat, 100000)
        total_all += len(pos)
        firsts = pos[:a.max]
        if pos:
            log.append("  %-22s ×%-4d 例: %s" % (name, len(pos), ", ".join(("0x%x" % (base + p)) if base is not None else "@0x%x" % p for p in firsts)))
        for p in firsts:
            item = {"name": name, "bytes": pat.hex(), "offset": p}
            if base is not None:
                item["vaddr"] = "0x%x" % (base + p)
            rows.append(item)
    log.append("  （共命中 %d 处；纯字节扫描可能跨指令边界，请用反汇编核对）" % total_all)
    payload = {"ok": True, "file": a.file, "size": len(data), "base": ("0x%x" % base) if base is not None else "",
               "gadgets": rows, "hit_total": total_all,
               "counts": {name: len(scan(data, pat, 100000)) for name, pat in GADGETS if not only or any(k in name.lower() for k in only)}}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())