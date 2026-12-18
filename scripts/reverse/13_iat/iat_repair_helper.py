#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""iat_repair_helper.py —— 脱壳后 dump 的 IAT 体检与修复指引。

脱壳流程里最容易翻车的一步是"dump 完打不开"：
程序在内存里被解压成一份，但导入表（IAT）里存的还是**运行时地址**，
文件里没有对应的节，加载器就找不到函数。

这个脚本做的事：
  1) 读出 dump 的 IAT 每一项，判断它是"已经填好的运行时地址"还是"原始 RVA/名字"；
  2) 把可疑项（0、越界、指向未映射区间）列出来 —— 这些就是要修的；
  3) 打印一份可直接照做的 Scylla 操作清单，并把 dump 的 OEP 建议值写出来。

示例：
  python iat_repair_helper.py dumped.exe
  python iat_repair_helper.py dumped.exe --oep 0x1234
"""
import struct
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass



def parse_pe(data):
    e = struct.unpack("<I", data[0x3C:0x40])[0]
    coff = e + 4
    nsec = struct.unpack("<H", data[coff + 2:coff + 4])[0]
    opt_size = struct.unpack("<H", data[coff + 16:coff + 18])[0]
    opt = coff + 20
    pe64 = struct.unpack("<H", data[opt:opt + 2])[0] == 0x20B
    ep = struct.unpack("<I", data[opt + 16:opt + 20])[0]
    imgbase = struct.unpack("<Q" if pe64 else "<I",
                            data[opt + 24:opt + 32] if pe64 else data[opt + 28:opt + 32])[0]
    img_size = struct.unpack("<I", data[opt + 56:opt + 60])[0]
    dd = opt + (112 if pe64 else 96)
    imp_rva = struct.unpack("<I", data[dd + 8:dd + 12])[0]
    tls_rva = struct.unpack("<I", data[dd + 9 * 8 + 8:dd + 9 * 8 + 12])[0] if len(data) > dd + 9 * 8 + 12 else 0
    secs = []
    so = opt + opt_size
    for i in range(nsec):
        b = data[so + i * 40: so + (i + 1) * 40]
        name = b[:8].rstrip(b"\x00").decode("latin-1")
        vsize, vaddr, rsize, raddr = struct.unpack("<IIII", b[8:24])
        secs.append({"name": name, "vaddr": vaddr, "vsize": vsize,
                     "raddr": raddr, "rsize": rsize})
    return {"pe64": pe64, "ep": ep, "imgbase": imgbase, "img_size": img_size,
            "imp_rva": imp_rva, "tls_rva": tls_rva, "secs": secs, "size": len(data)}


def rva2off(pe, rva):
    for s in pe["secs"]:
        if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rsize"]):
            d = rva - s["vaddr"]
            if d < s["rsize"]:
                return s["raddr"] + d
    return None


def main():
    if len(sys.argv) < 2:
        print("用法: python iat_repair_helper.py <dump 出来的 exe> [--oep RVA]")
        return
    path = sys.argv[1]
    data = open(path, "rb").read()
    if data[:2] != b"MZ":
        print("[!] 不是 PE")
        return
    pe = parse_pe(data)
    step = 8 if pe["pe64"] else 4
    ptr_fmt = "<Q" if pe["pe64"] else "<I"

    print("[*] %s  %s" % (path, "PE32+" if pe["pe64"] else "PE32"))
    print("    镜像基址 0x%x  镜像大小 0x%x  入口 RVA 0x%x"
          % (pe["imgbase"], pe["img_size"], pe["ep"]))
    print("    TLS 目录 RVA 0x%x %s" % (pe["tls_rva"],
          "(有 TLS 回调，反调试常见)" if pe["tls_rva"] else "(无)"))

    if not pe["imp_rva"]:
        print("\n[!] 数据目录里导入表 RVA 为 0 —— dump 过程中被清掉了")
        print("    直接进 Scylla：IAT Autosearch 找不回就手工填 RVA，再 Get Imports")
        return

    off = rva2off(pe, pe["imp_rva"])
    print("\n[导入目录] RVA 0x%x -> 文件偏移 %s" % (pe["imp_rva"], hex(off) if off else "?"))
    if off is None:
        print("    [!] 导入目录的 RVA 落不到任何节里 —— 这就是 dump 失败的原因")
        print("    修法：把 dump 按内存镜像展开（节区对齐改成 0x1000/0x200 一致），或让 Scylla 重建")
        return

    inside = 0
    outside = 0
    empties = 0
    samples = []
    p = off
    while p + 20 <= len(data):
        desc = data[p:p + 20]
        if desc == b"\x00" * 20:
            break
        oft, _ts, _fwd, name_rva, ft = struct.unpack("<IIIII", desc)
        q = rva2off(pe, ft)
        if q is None:
            print("    [!] thunk 表 RVA 0x%x 不在任何节内" % ft)
            break
        idx = 0
        while q + step <= len(data) and idx < 8192:
            v = struct.unpack(ptr_fmt, data[q:q + step])[0]
            if v == 0:
                empties += 1
                break
            elif v < 0x10000000:
                inside += 1
                if len(samples) < 6:
                    samples.append((ft + idx * step, v, "RVA(磁盘形态)"))
            elif pe["imgbase"] <= v < pe["imgbase"] + pe["img_size"]:
                inside += 1
                if len(samples) < 6:
                    samples.append((ft + idx * step, v, "基址+RVA(半修)"))
            else:
                outside += 1
                if len(samples) < 6:
                    samples.append((ft + idx * step, v, "运行时地址"))
            q += step
            idx += 1
        p += 20

    total = inside + outside + empties
    print("\n[IAT 形态] 共 %d 项：RVA/半修 %d、运行时地址 %d、空槽 %d"
          % (total, inside, outside, empties))
    for rva, v, kind in samples:
        print("    IAT RVA 0x%-8x = 0x%-16x  %s" % (rva, v, kind))

    verdict = "unknown"
    if total == 0:
        verdict = "empty"
    elif outside > total * 0.5:
        verdict = "dump"
    else:
        verdict = "disk"

    print("\n[判定] ", end="")
    if verdict == "dump":
        print("这是一份**内存 dump**（IAT 里是 0x7ff.../0x140... 这类运行时地址），")
        print("        必须用 Scylla 重建导入表，否则加载器找不到这些地址。")
    elif verdict == "disk":
        print("这看起来是**磁盘上的原件**（IAT 里存的是指向名字表的 RVA），")
        print("        不需要修复。它本来就能直接运行；要修的是脱壳后的 dump。")
    else:
        print("导入表为空或异常，参考下面的清单处理。")

    print("""
[Scylla 修复清单]
  1. 用 x64dbg 打开**原始加壳文件**并运行到 OEP（不是打开 dump 文件）
  2. 在 OEP 停下后：插件 -> Scylla
  3. OEP 一栏填当前 EIP（就是停下的地址），点 IAT Autosearch
  4. 点 Get Imports，确认列表里模块与函数都解析出来了（红的要手工删/加）
  5. 点 Dump，把进程内存 dump 成新文件
  6. 点 Fix Dump，选中刚才 dump 的文件 —— Scylla 会写回修正后的 IAT 与 OEP
  7. 用 13_iat/iat_dump.py 再验一次，然后运行

[OEP 建议值] 本次 dump 记录的入口 RVA = 0x%x（如果和实际不符，Scylla 里手填）
""" % pe["ep"])


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
