#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""iat_dump.py —— 完整导出导入表（含序号导入与延迟导入）。

为什么需要它：
  反汇编里看到的是 call qword ptr [rip+0x1234]，你只知道"调了个外部函数"。
  把 IAT 导出来，那张表就能翻译成 call <MessageBoxA>。

输出三列：IAT 地址（运行时真实地址）/ 所属 DLL / 函数名（或序号）。

示例：
  python iat_dump.py sample.exe
  python iat_dump.py sample.exe --csv iat.csv
"""
import csv
import struct
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass



def parse_pe(data):
    if data[:2] != b"MZ":
        return None
    e = struct.unpack("<I", data[0x3C:0x40])[0]
    if data[e:e + 4] != b"PE\x00\x00":
        return None
    coff = e + 4
    nsec = struct.unpack("<H", data[coff + 2:coff + 4])[0]
    opt_size = struct.unpack("<H", data[coff + 16:coff + 18])[0]
    opt = coff + 20
    pe64 = struct.unpack("<H", data[opt:opt + 2])[0] == 0x20B
    imgbase = struct.unpack("<Q" if pe64 else "<I",
                            data[opt + 24:opt + 32] if pe64 else data[opt + 28:opt + 32])[0]
    dd = opt + (112 if pe64 else 96)
    imp_rva = struct.unpack("<I", data[dd + 8:dd + 12])[0]
    delay_rva = struct.unpack("<I", data[dd + 13 * 8 + 8:dd + 13 * 8 + 12])[0] if pe64 else \
                struct.unpack("<I", data[dd + 13 * 8 + 8:dd + 13 * 8 + 12])[0]
    secs = []
    so = opt + opt_size
    for i in range(nsec):
        b = data[so + i * 40: so + (i + 1) * 40]
        vsize, vaddr, rsize, raddr = struct.unpack("<IIII", b[8:24])
        secs.append((vaddr, max(vsize, rsize), raddr, rsize))
    return {"pe64": pe64, "imgbase": imgbase, "secs": secs, "imp_rva": imp_rva,
            "delay_rva": delay_rva, "size": len(data)}


def rva2off(pe, rva):
    for vaddr, vsize, raddr, rsize in pe["secs"]:
        if vaddr <= rva < vaddr + vsize:
            d = rva - vaddr
            if d < rsize:
                return raddr + d
    return None


def cstr(data, off, limit=256):
    if off is None or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + limit)
    if end < 0:
        end = off + limit
    return data[off:end].decode("latin-1", "replace")


def dump(data, pe, base_rva, tag):
    rows = []
    p = rva2off(pe, base_rva)
    if p is None:
        return rows
    step = 8 if pe["pe64"] else 4
    thunk_fmt = "<Q" if pe["pe64"] else "<I"
    while p + 20 <= len(data):
        desc = data[p:p + 20]
        if desc == b"\x00" * 20:
            break
        oft, _ts, _fwd, name_rva, ft = struct.unpack("<IIIII", desc)
        dll = cstr(data, rva2off(pe, name_rva)) if name_rva else "?"
        thunk_rva = oft or ft
        q = rva2off(pe, thunk_rva)
        idx = 0
        while q is not None and q + step <= len(data) and idx < 8192:
            v = struct.unpack(thunk_fmt, data[q:q + step])[0]
            if v == 0:
                break
            flag = (1 << 63) if pe["pe64"] else (1 << 31)
            if v & flag:
                fname = "序号 #%d" % (v & 0xFFFF)
            else:
                hname = rva2off(pe, (v & 0x7FFFFFFF) if not pe["pe64"] else (v & 0x7FFFFFFFFFFFFFFF))
                fname = cstr(data, hname + 2) if hname is not None else "?"
            rows.append({"tag": tag, "dll": dll, "func": fname,
                         "iat_rva": hex(ft + idx * step),
                         "iat_va": hex(pe["imgbase"] + ft + idx * step)})
            q += step
            idx += 1
        p += 20
    return rows


def main():
    if len(sys.argv) < 2:
        print("用法: python iat_dump.py <PE> [--csv out.csv]")
        return
    path = sys.argv[1]
    data = open(path, "rb").read()
    pe = parse_pe(data)
    if not pe:
        print("[!] 不是 PE")
        return
    print("[*] %s  %s  基址 0x%x" % (path, "PE32+" if pe["pe64"] else "PE32", pe["imgbase"]))

    rows = dump(data, pe, pe["imp_rva"], "导入")
    if pe["delay_rva"]:
        rows += dump(data, pe, pe["delay_rva"], "延迟导入")

    mods = {}
    for r in rows:
        mods.setdefault(r["dll"], 0)
        mods[r["dll"]] += 1
    print("\n[模块] %d 个，函数 %d 个" % (len(mods), len(rows)))
    for m, c in sorted(mods.items(), key=lambda kv: -kv[1]):
        print("  %-30s %3d" % (m, c))

    print("\n[明细]")
    print("  %-10s %-10s %-14s %-28s %s" % ("类型", "IAT RVA", "IAT VA", "模块", "函数"))
    for r in rows:
        print("  %-10s %-10s %-14s %-28s %s"
              % (r["tag"], r["iat_rva"], r["iat_va"], r["dll"][:28], r["func"]))

    if "--csv" in sys.argv:
        out = sys.argv[sys.argv.index("--csv") + 1]
        with open(out, "w", encoding="utf-8-sig", newline="") as w:
            cw = csv.DictWriter(w, fieldnames=["tag", "dll", "func", "iat_rva", "iat_va"])
            cw.writeheader()
            cw.writerows(rows)
        print("\n[+] CSV 写入 %s" % out)


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
