#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_artifacts.py — 把目录打包成 zip 归档（CTFkit · automation 方向 · 文件批处理）

把 runs/ 或某个目录（题目附件、证据截图等）压成一个 zip：递归收集文件、可选通配符过滤、
超过 --max-mb 拒绝打包（防误打包超大目录），输出条目数/压缩前后字节数。

用法示例：
    python scripts/automation/pack_artifacts.py --src runs --out dist/runs.zip
    python scripts/automation/pack_artifacts.py --src runs --out dist/runs.zip --include "*.json;*.txt"
"""
import argparse
import fnmatch
import json
import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
ROOT = os.path.dirname(SCRIPTS)


def parse_patterns(text):
    pats = []
    for p in (text or "").replace("；", ";").replace(",", ";").split(";"):
        p = p.strip()
        if p:
            pats.append(p)
    return pats


def main():
    ap = argparse.ArgumentParser(description="把目录递归打包成 zip（可选 --include 通配符过滤、--max-mb 体积上限）",
                                 epilog="示例: pack_artifacts.py --src runs --out dist/runs.zip")
    ap.add_argument("--src", required=True, help="要打包的目录")
    ap.add_argument("--out", required=True, help="输出 zip 路径（如 dist/runs.zip）")
    ap.add_argument("--include", default="", help="只打包匹配的文件（; 分隔的通配符，如 *.json;*.txt）")
    ap.add_argument("--max-mb", type=float, default=200, help="源目录总字节上限（MB，默认 200）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    if not os.path.isdir(a.src):
        msg = "目录不存在: %s" % a.src
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    pats = parse_patterns(a.include)
    files, total = [], 0
    for dp, _, fns in os.walk(a.src):
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, a.src)
            if pats and not any(fnmatch.fnmatch(fn, p) or fnmatch.fnmatch(rel.replace(os.sep, "/"), p) for p in pats):
                continue
            try:
                sz = os.path.getsize(full)
            except OSError:
                continue
            files.append((full, rel))
            total += sz
    if total > a.max_mb * 1024 * 1024:
        msg = "源目录太大（%.2f MB > 上限 %.1f MB），拒绝打包；调大 --max-mb 或缩小 --src / 加 --include" % (
            total / 1048576.0, a.max_mb)
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        base = os.path.basename(os.path.abspath(a.src.rstrip("/\\")))
        with zipfile.ZipFile(a.out, "w", zipfile.ZIP_DEFLATED) as z:
            for full, rel in files:
                z.write(full, os.path.join(base, rel).replace(os.sep, "/"))
        out_bytes = os.path.getsize(a.out)
    except OSError as e:
        msg = "写 zip 失败: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    log = ["[归档] %d 个文件，%d → %d 字节（%.1f%%），写到 %s" % (
        len(files), total, out_bytes, (100.0 * out_bytes / total if total else 0.0), a.out)]
    payload = {"ok": True, "src": a.src, "out": a.out, "files": len(files), "bytes_in": total,
               "bytes_out": out_bytes, "entries": [os.path.join(base, rel).replace(os.sep, "/") for _, rel in files][:50]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())