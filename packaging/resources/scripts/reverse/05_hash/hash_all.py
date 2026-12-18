#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hash_all.py -- 批量给文件算 MD5 / SHA1 / SHA256,并输出大小与路径。

用法:
    python hash_all.py C:\\samples
    python hash_all.py C:\\samples --csv 指纹.csv
    python hash_all.py 单个文件.exe
"""
import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


import hashlib
import os


def digest(path, ablk=1 << 20):
    h1 = hashlib.md5()
    h2 = hashlib.sha1()
    h3 = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            blk = f.read(ablk)
            if not blk:
                break
            h1.update(blk)
            h2.update(blk)
            h3.update(blk)
    return h1.hexdigest(), h2.hexdigest(), h3.hexdigest()


def main():
    args = _sys.argv[1:]
    if not args:
        print("用法: python hash_all.py <目录或文件> [--csv 输出.csv]")
        return
    target = args[0]
    csvp = None
    if "--csv" in args:
        csvp = args[args.index("--csv") + 1]

    files = []
    if os.path.isfile(target):
        files = [target]
    elif os.path.isdir(target):
        for dp, dn, fn in os.walk(target):
            for f in fn:
                files.append(os.path.join(dp, f))
    else:
        print("路径不存在:", target)
        return

    rows = []
    for p in files:
        try:
            size = os.path.getsize(p)
            m, s1, s256 = digest(p)
            rows.append((size, m, s1, s256, p))
        except OSError as e:
            print("[跳过]", p, e)

    rows.sort()
    print("%-10s %-34s %-42s %s" % ("大小", "MD5", "SHA256", "路径"))
    for size, m, s1, s256, p in rows:
        print("%-10d %-34s %-42s %s" % (size, m, s256[:40] + "..", p))
    print("\n共 %d 个文件" % len(rows))

    if csvp:
        with open(csvp, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["size", "md5", "sha1", "sha256", "path"])
            for size, m, s1, s256, p in rows:
                w.writerow([size, m, s1, s256, p])
        print("已写出", csvp)


if __name__ == "__main__":
    try:
            import csv
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
