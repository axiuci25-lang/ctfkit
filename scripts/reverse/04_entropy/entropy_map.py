#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""entropy_map.py -- 按块算信息熵,画出"文件的温度图",定位加密/压缩区段。

熵(entropy)衡量数据有多"乱":
    0.0 = 全是同一个字节(极有规律)
    5~6 = 正常机器码/文本
    7.2 以上 = 高度混乱(压缩数据 / 加密数据 / 随机数)

用法:
    python entropy_map.py 样本.bin
    python entropy_map.py 样本.bin -b 4096          # 每块 4096 字节
    python entropy_map.py 样本.bin --csv 熵值.csv
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import math
import sys


def entropy(block):
    if not block:
        return 0.0
    counts = [0] * 256
    for c in block:
        counts[c] += 1
    n = len(block)
    e = 0.0
    for c in counts:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e


def bar(e, width=40):
    k = int(e / 8.0 * width)
    return "#" * k + "." * (width - k)


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    path = args[0]
    size = 1024
    csv = None
    if "-b" in args:
        size = int(args[args.index("-b") + 1])
    if "--csv" in args:
        csv = args[args.index("--csv") + 1]

    data = open(path, "rb").read()
    print("文件: %s  (%d 字节, 每块 %d)" % (path, len(data), size))
    print("%-10s %-6s %s" % ("偏移", "熵值", "分布"))
    rows = []
    hi = []
    for off in range(0, len(data), size):
        blk = data[off:off + size]
        e = entropy(blk)
        rows.append((off, e))
        print("0x%08X %5.2f  %s" % (off, e, bar(e)))
        if e >= 7.2 and len(blk) >= size // 2:
            hi.append((off, off + len(blk), e))

    print("\n---- 高熵区段(>= 7.2) ----")
    if not hi:
        print("没有。整个文件没有明显加密/压缩区。")
    else:
        # 把相邻的块合并成区间
        merged = []
        for a, b, e in hi:
            if merged and a <= merged[-1][1]:
                merged[-1][1] = b
            else:
                merged.append([a, b, e])
        for a, b, e in merged:
            print("0x%08X - 0x%08X   (%.1f KB, 峰值熵 %.2f)" % (a, b, (b - a) / 1024.0, e))
        print("\n解读:高熵区很可能是**加壳后的代码**或**加密的数据**。")
        print("      如果高熵区几乎覆盖整个文件 -> 整个文件被加密/压缩;")
        print("      如果只有开头或结尾一小段 -> 可能是附加数据(隐写)或分段压缩。")

    if csv:
        with open(csv, "w", encoding="utf-8") as f:
            f.write("offset,entropy\n")
            for off, e in rows:
                f.write("%d,%.4f\n" % (off, e))
        print("\n已导出 CSV:", csv)


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
