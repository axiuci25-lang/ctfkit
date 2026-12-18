#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patch_diff.py —— 两个文件的差异区段报告 + 可重放的补丁清单。

用途：
  * 验证补丁 "只改了我想要的地方"（打补丁前后各留一份，diff 一下）；
  * 比较两个样本版本，找出改动的常量/字符串；
  * 把差异固化成 JSON，交给别人原样重放。

示例：
  python patch_diff.py before.exe after.exe
  python patch_diff.py before.exe after.exe --json diff.json
  python patch_diff.py before.exe after.exe --replay   （按 diff.json 自动重放）
"""
import json
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass



def diff_runs(a, b, min_gap=16):
    """找出所有连续不同的区间；间隔小于 min_gap 的合并，避免碎成一地。"""
    n = min(len(a), len(b))
    runs = []
    i = 0
    while i < n:
        if a[i] != b[i]:
            start = i
            last = i
            while i < n and (a[i] != b[i] or i - last < min_gap):
                if a[i] != b[i]:
                    last = i
                i += 1
            runs.append((start, last + 1))
        else:
            i += 1
    if len(a) != len(b):
        runs.append((n, max(len(a), len(b))))
    return runs


def main():
    if len(sys.argv) < 3:
        print("用法: python patch_diff.py <原文件> <新文件> [--json out.json] [--replay]")
        return
    a = open(sys.argv[1], "rb").read()
    b = open(sys.argv[2], "rb").read()
    print("[*] A %s  %d 字节" % (sys.argv[1].split("/")[-1], len(a)))
    print("[*] B %s  %d 字节" % (sys.argv[2].split("/")[-1], len(b)))
    if len(a) != len(b):
        print("    [!] 长度不同（差 %d 字节），可能是追加/截断，也可能是重打包" % (len(b) - len(a)))

    runs = diff_runs(a, b)
    changed = sum(e - s for s, e in runs)
    print("\n[*] 差异区段 %d 处，涉及 %d 字节（占 %.2f%%）"
          % (len(runs), changed, changed * 100.0 / max(1, len(a))))

    patches = []
    for s, e in runs[:60]:
        old = a[s:e]
        new = b[s:e]
        print("\n[0x%08x] 长度 %d" % (s, e - s))
        print("  原: %s%s" % (" ".join("%02x" % x for x in old[:24]),
                              " ..." if len(old) > 24 else ""))
        print("  新: %s%s" % (" ".join("%02x" % x for x in new[:24]),
                              " ..." if len(new) > 24 else ""))
        try:
            print("  原文本: %r" % old.decode("ascii"))
            print("  新文本: %r" % new.decode("ascii"))
        except UnicodeDecodeError:
            pass
        patches.append({"offset": s, "old": old.hex(), "new": new.hex()})
    if len(runs) > 60:
        print("\n... 还有 %d 处未显示" % (len(runs) - 60))

    if "--json" in sys.argv:
        out = sys.argv[sys.argv.index("--json") + 1]
        json.dump({"size_a": len(a), "size_b": len(b), "patches": patches},
                  open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print("\n[+] 补丁清单写入 %s" % out)

    if "--replay" in sys.argv:
        src = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
        if not src:
            print("[!] --replay 需要配合 --json 指定清单文件")
            return
        plan = json.load(open(src, encoding="utf-8"))
        buf = bytearray(a)
        for p in plan["patches"]:
            off = p["offset"]
            new = bytes.fromhex(p["new"])
            if bytes(buf[off:off + len(new)]) != bytes.fromhex(p["old"]):
                print("[!] 偏移 0x%x 的原字节不匹配，拒绝写入（可能已经打过补丁）" % off)
                continue
            buf[off:off + len(new)] = new
        open(sys.argv[2], "wb").write(bytes(buf))
        print("[+] 已按清单重放到 %s" % sys.argv[2])


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
