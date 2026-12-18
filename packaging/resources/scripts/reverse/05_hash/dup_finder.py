#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dup_finder.py -- 在一个目录里找"内容完全一样"的文件。

两段式:先按文件大小分组(便宜),再对同大小的文件算 SHA256(昂贵)。
这样即使扫几十万个文件也不会慢。

用法:
    python dup_finder.py C:\\samples
    python dup_finder.py C:\\samples --min-size 1024
"""
import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


import hashlib
import os
from collections import defaultdict


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def main():
    args = _sys.argv[1:]
    if not args:
        print("用法: python dup_finder.py <目录> [--min-size 字节]")
        return
    root = args[0]
    min_size = 0
    if "--min-size" in args:
        min_size = int(args[args.index("--min-size") + 1])

    by_size = defaultdict(list)
    total = 0
    for dp, dn, fn in os.walk(root):
        for name in fn:
            p = os.path.join(dp, name)
            try:
                sz = os.path.getsize(p)
            except OSError:
                continue
            if sz < min_size:
                continue
            total += 1
            by_size[sz].append(p)

    groups = []
    for sz, paths in by_size.items():
        if len(paths) < 2:
            continue
        by_hash = defaultdict(list)
        for p in paths:
            try:
                by_hash[sha256_of(p)].append(p)
            except OSError:
                pass
        for h, ps in by_hash.items():
            if len(ps) > 1:
                groups.append((sz, h, ps))

    groups.sort(key=lambda g: (-len(g[2]), g[0]))
    print("扫描 %d 个文件, 大小相同的候选组 %d 个" %
          (total, sum(1 for v in by_size.values() if len(v) > 1)))
    if not groups:
        print("没有发现重复文件。")
        return
    wasted = 0
    for sz, h, ps in groups:
        print("\n[重复 %d 份] %d 字节  sha256=%s" % (len(ps), sz, h[:24] + ".."))
        for p in ps:
            print("   ", p)
        wasted += sz * (len(ps) - 1)
    print("\n合计可回收空间约 %.2f MB" % (wasted / 1048576.0))


if __name__ == "__main__":
    from collections import defaultdict
    main()
