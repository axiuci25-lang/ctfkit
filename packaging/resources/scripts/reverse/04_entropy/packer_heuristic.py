#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""packer_heuristic.py -- 加壳嫌疑体检:用 6 条启发式规则给文件打分。

不判断"是哪个壳",只判断"像不像加了壳"。

用法:
    python packer_heuristic.py 样本.exe
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import math
import struct
import sys

# 常见壳的节名特征
PACKER_SECTIONS = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack",
    ".themida": "Themida", ".winlice": "Themida",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect",
    ".nsp0": "NsPack", ".petite": "Petite",
    ".MPRESS1": "MPRESS", ".MPRESS2": "MPRESS",
    ".enigma1": "Enigma", ".pklstb": "PKLite",
    "PEC2": "PECompact", "pec1": "PECompact",
    ".perplex": "Perplex",
}
SUSPICIOUS_ONLY_IMPORTS = {"LoadLibraryA", "LoadLibraryW", "GetProcAddress",
                           "VirtualAlloc", "VirtualProtect"}


def entropy(block):
    if not block:
        return 0.0
    counts = [0] * 256
    for c in block:
        counts[c] += 1
    n = len(block)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    b = open(sys.argv[1], "rb").read()
    if b[:2] != b"MZ":
        print("不是 PE 文件,这个脚本只做 PE 启发式。其他格式请用 entropy_map.py")
        return
    lfanew = u32(b, 0x3C)
    coff = lfanew + 4
    nsec = u16(b, coff + 2)
    optsz = u16(b, coff + 16)
    opt = coff + 20
    plus = u16(b, opt) == 0x20B
    entry = u32(b, opt + 16)
    nimp = 0
    try:
        imp_rva = u32(b, opt + (112 if plus else 96) + 8)  # 数据目录[1] = 导入表
        nimp = -1 if imp_rva else 0
    except Exception:
        pass

    sh = opt + optsz
    secs = []
    for i in range(nsec):
        p = sh + i * 40
        name = b[p:p + 8].rstrip(b"\0").decode("latin-1")
        vsz = u32(b, p + 8)
        va = u32(b, p + 12)
        rsz = u32(b, p + 16)
        roff = u32(b, p + 20)
        ch = u32(b, p + 36)
        body = b[roff:roff + rsz]
        secs.append({"name": name, "vsz": vsz, "va": va, "rsz": rsz,
                     "roff": roff, "ch": ch, "ent": entropy(body)})

    score = 0
    reasons = []

    # 规则 1:节名直接命中壳特征
    for s in secs:
        if s["name"] in PACKER_SECTIONS:
            score += 40
            reasons.append("节名 %s 是 %s 的特征节名" % (s["name"], PACKER_SECTIONS[s["name"]]))

    # 规则 2:某个节熵 >= 7.2
    for s in secs:
        if s["rsz"] >= 512 and s["ent"] >= 7.2:
            score += 25
            reasons.append("节 %s 熵值 %.2f(>=7.2,内容是压缩或加密的)" % (s["name"], s["ent"]))

    # 规则 3:入口点落在最后一个节
    if secs:
        last = secs[-1]
        if last["va"] <= entry < last["va"] + max(last["vsz"], last["rsz"]):
            score += 20
            reasons.append("入口点落在最后一个节 %s(壳的常见布局)" % last["name"])

    # 规则 4:存在可写又可执行的节
    for s in secs:
        if (s["ch"] & 0x80000000) and (s["ch"] & 0x20000000):
            score += 20
            reasons.append("节 %s 同时可写可执行(RWX)" % s["name"])

    # 规则 5:节的虚拟大小远大于文件大小(运行时才解压出来)
    for s in secs:
        if s["vsz"] > 0 and s["rsz"] > 0 and s["vsz"] > s["rsz"] * 4:
            score += 15
            reasons.append("节 %s 虚拟大小(%d)远大于文件大小(%d),运行时才展开" %
                           (s["name"], s["vsz"], s["rsz"]))

    # 规则 6:导入表异常
    if nimp == 0:
        score += 15
        reasons.append("**没有导入表**——正常程序不可能不调用系统函数")
    elif nimp == -1 and secs:
        score += 5
        reasons.append("有导入表(需进一步看是否只有 LoadLibrary/GetProcAddress)")

    print("=" * 62)
    print("文件 :", sys.argv[1])
    print("节表 :")
    for s in secs:
        print("  %-10s VA=0x%-8X 文件大小=%-8d 熵=%.2f" % (s["name"], s["va"], s["rsz"], s["ent"]))
    print("\n命中理由:")
    if not reasons:
        print("  (无)")
    for r in reasons:
        print("  -", r)
    print("\n总分: %d / 155" % score)
    if score >= 60:
        print("结论: **高度可疑,很可能加了壳**。下一步: 12_unpack/packer_id.py")
    elif score >= 30:
        print("结论: 有一定嫌疑,先人工看一下节表和熵值分布。")
    else:
        print("结论: 不太像加壳。可以直接反汇编。")


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
