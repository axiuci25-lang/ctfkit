#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""safe_unzip.py — 安全解压 zip（CTFkit · automation · 运维/自愈 · v1.10.0）

解压前先逐条检查 zip 条目：路径穿越（../）、绝对路径、盘符、符号链接、总解压大小上限（防 zip 炸弹）。
默认干跑只输出计划；确认安全后加 --apply 才真正写文件；目标文件已存在时默认拒绝，--overwrite 才覆盖。
退出码：0 成功（干跑/解压完成）；1 发现恶意/越界条目、超限或目标已存在；2 参数/坏 zip。

用法：
    python scripts/automation/safe_unzip.py --zip ./challenge.zip --out ./out
    python scripts/automation/safe_unzip.py --zip ./challenge.zip --out ./out --apply --json
"""
import argparse
import json
import os
import re
import stat
import sys
import zipfile

import _ops_common as C

DRIVE_RE = re.compile(r"^[A-Za-z]:")


def inspect_zip(zip_path, max_mb=50.0):
    """返回 (entries, suspicious, total_size, max_bytes)。不写任何文件。"""
    max_bytes = int(max(0.0, max_mb) * 1024 * 1024)
    entries, suspicious = [], []
    total = 0
    zf = zipfile.ZipFile(zip_path)
    with zf:
        for info in zf.infolist():
            name = info.filename
            norm = name.replace("\\", "/")
            is_dir = name.endswith("/")
            reasons = []
            if not norm:
                reasons.append("empty_name")
            if norm.startswith("/") or DRIVE_RE.match(norm):
                reasons.append("absolute_path")
            parts = [p for p in norm.split("/") if p not in ("", ".")]
            if any(p == ".." for p in parts):
                reasons.append("path_traversal")
            mode = (info.external_attr >> 16) & 0o170000
            if stat.S_ISLNK(mode):
                reasons.append("symlink")
            target = "/".join(parts)
            if not target and not is_dir:
                reasons.append("empty_target")
            size = info.file_size
            total += size
            if reasons:
                suspicious.append({"name": name, "reasons": reasons, "size": size})
            entries.append({"name": name, "target": target, "size": size, "is_dir": is_dir,
                            "compressed_size": info.compress_size})
    return entries, suspicious, total, max_bytes


def main():
    ap = argparse.ArgumentParser(description="安全解压 zip：防路径穿越/绝对路径/符号链接/zip 炸弹，默认干跑")
    ap.add_argument("--zip", required=True, dest="zip_path", help="要检查/解压的 zip 文件")
    ap.add_argument("--out", required=True, help="解压目标目录")
    ap.add_argument("--apply", action="store_true", help="真的解压（不加只输出干跑计划）")
    ap.add_argument("--overwrite", action="store_true", help="允许覆盖已存在的目标文件（默认拒绝）")
    ap.add_argument("--max-mb", type=float, default=50.0, help="解压后总大小上限（MB，默认 50）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def err(msg, code=2):
        obj = {"ok": False, "error": msg}
        print(json.dumps(obj, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.zip_path):
        return err("zip 文件不存在: %s" % a.zip_path)
    if not zipfile.is_zipfile(a.zip_path):
        return err("不是合法的 zip 文件: %s" % a.zip_path)
    if a.max_mb < 0:
        return err("--max-mb 不能为负")
    try:
        entries, suspicious, total, max_bytes = inspect_zip(a.zip_path, a.max_mb)
    except (zipfile.BadZipFile, OSError) as e:
        return err("读取 zip 失败: %s" % e)

    if suspicious:
        r = {"ok": False, "error": "发现危险条目，拒绝解压", "suspicious": suspicious,
             "entries": len(entries), "total_bytes": total, "extracted": False}
        if a.json:
            C.json_print(r)
        else:
            print("[!] 发现 %d 个危险条目，拒绝解压：" % len(suspicious))
            for s in suspicious[:20]:
                print("    %s  ← %s" % (s["name"], ",".join(s["reasons"])))
        return 1
    if total > max_bytes:
        r = {"ok": False, "error": "解压后总大小 %d 字节超过上限 %d 字节（疑似 zip 炸弹）" % (total, max_bytes),
             "entries": len(entries), "total_bytes": total, "extracted": False}
        if a.json:
            C.json_print(r)
        else:
            print("[!] " + r["error"])
        return 1

    out_abs = os.path.abspath(a.out)
    files = [e for e in entries if not e["is_dir"] and e["target"]]
    existing = []
    for e in files:
        dst = os.path.abspath(os.path.join(out_abs, *e["target"].split("/")))
        if not (dst == out_abs or dst.startswith(out_abs + os.sep)):
            return err("内部错误：目标越界 %s" % e["target"])
        if os.path.exists(dst):
            existing.append(e["target"])
    if a.apply and existing and not a.overwrite:
        r = {"ok": False, "error": "目标已存在 %d 个文件（加 --overwrite 才覆盖）" % len(existing),
             "existing": existing, "extracted": False}
        if a.json:
            C.json_print(r)
        else:
            print("[!] " + r["error"])
        return 1

    written, written_bytes = 0, 0
    if a.apply:
        os.makedirs(out_abs, exist_ok=True)
        with zipfile.ZipFile(a.zip_path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                norm = info.filename.replace("\\", "/")
                parts = [p for p in norm.split("/") if p not in ("", ".")]
                dst = os.path.abspath(os.path.join(out_abs, *parts))
                if not (dst.startswith(out_abs + os.sep)):
                    return err("内部错误：目标越界 %s" % info.filename)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with zf.open(info, "r") as src, open(dst, "wb") as dstf:
                    while True:
                        b = src.read(65536)
                        if not b:
                            break
                        dstf.write(b)
                        written_bytes += len(b)
                written += 1

    r = {"ok": True, "zip": os.path.abspath(a.zip_path), "out": out_abs, "entries": len(entries),
         "files": len(files), "total_bytes": total, "suspicious": [], "extracted": bool(a.apply),
         "files_written": written, "bytes_written": written_bytes,
         "overwrite": bool(a.overwrite), "existing": existing, "plan": [e["target"] for e in files]}
    if a.json:
        C.json_print(r)
    else:
        print("[安全解压] %s → %s" % (r["zip"], r["out"]))
        print("  条目 %d 个（文件 %d）· 解压后合计 %s · 安全检查通过" % (len(entries), len(files), C.human_size(total)))
        if a.apply:
            print("  ✅ 已解压 %d 个文件，写入 %s" % (written, C.human_size(written_bytes)))
        else:
            print("  （干跑：未写任何文件；确认后加 --apply）")
    return 0


if __name__ == "__main__":
    sys.exit(main())