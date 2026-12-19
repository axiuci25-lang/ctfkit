#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""text_replace.py — 批量文本查找替换（CTFkit · automation · 文件批处理 · v1.10.0）

递归扫描目录里匹配 --include 的 UTF-8 文本文件（跳过二进制/非 UTF-8），按字面量或正则替换。
默认干跑只输出命中计划；加 --apply 才写文件；--backup 会在覆盖前把原文件另存为 <文件名>.bak。

用法：
    python scripts/automation/text_replace.py --dir ./docs --find "旧地址" --replace "新地址" --include "*.md"
    python scripts/automation/text_replace.py --dir ./src --find "TODO" --replace "DONE" --apply --backup --json
"""
import argparse
import fnmatch
import json
import os
import re
import sys

import _ops_common as C


def main():
    ap = argparse.ArgumentParser(description="批量文本查找替换：支持字面量/正则、--include 过滤、默认干跑、--apply 写入")
    ap.add_argument("--dir", required=True, help="要扫描的目录")
    ap.add_argument("--find", required=True, help="要查找的文本（或 --regex 时的正则）")
    ap.add_argument("--replace", default="", help="替换成什么（默认空=删除）")
    ap.add_argument("--include", default="*", help="只处理匹配的文件名（; 分隔通配符，如 *.py;*.md，默认 *）")
    ap.add_argument("--regex", action="store_true", help="把 --find 当正则（re.sub），否则按字面量替换")
    ap.add_argument("--ignore-case", action="store_true", help="忽略大小写")
    ap.add_argument("--apply", action="store_true", help="真的写回文件（不加只干跑）")
    ap.add_argument("--backup", action="store_true", help="写回前生成 .bak 备份（仅 --apply 时）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def err(msg):
        obj = {"ok": False, "error": msg}
        print(json.dumps(obj, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    if not os.path.isdir(a.dir):
        return err("目录不存在或不是目录: %s" % a.dir)
    if a.find == "":
        return err("--find 不能为空")
    flags = re.IGNORECASE if a.ignore_case else 0
    try:
        pattern = re.compile(a.find if a.regex else re.escape(a.find), flags)
    except re.error as e:
        return err("正则不合法: %s" % e)
    pats = [p.strip() for p in a.include.replace("，", ";").split(";") if p.strip()] or ["*"]

    matched_files, total_repl = [], 0
    scanned, skipped_bin, skipped_enc = 0, 0, 0
    for p in C.iter_files(os.path.abspath(a.dir)):
        name = os.path.basename(p)
        if not any(fnmatch.fnmatch(name, pat) for pat in pats):
            continue
        scanned += 1
        try:
            raw = open(p, "rb").read()
        except OSError:
            continue
        if b"\x00" in raw:
            skipped_bin += 1
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            skipped_enc += 1
            continue
        count = len(pattern.findall(text))
        if count == 0:
            continue
        new_text = pattern.sub(a.replace, text)
        rel = os.path.relpath(p, a.dir).replace(os.sep, "/")
        applied = False
        if a.apply:
            try:
                if a.backup:
                    with open(p + ".bak", "wb") as bf:
                        bf.write(raw)
                with open(p, "w", encoding="utf-8", newline="") as f:
                    f.write(new_text)
                applied = True
            except OSError as e:
                return err("写入失败 %s: %s" % (p, e))
        matched_files.append({"path": rel, "count": count, "applied": applied})
        total_repl += count

    result = {"ok": True, "root": os.path.abspath(a.dir), "find": a.find, "replace": a.replace,
              "regex": bool(a.regex), "ignore_case": bool(a.ignore_case), "include": pats,
              "applied": bool(a.apply), "backup": bool(a.backup), "scanned": scanned,
              "skipped_binary": skipped_bin, "skipped_encoding": skipped_enc,
              "files_matched": len(matched_files), "replacements": total_repl, "files": matched_files}
    if a.json:
        C.json_print(result)
    else:
        print("[批量替换] %s · 扫描 %d 个文本候选，命中 %d 个文件 / %d 处" % (
            result["root"], scanned, len(matched_files), total_repl))
        for f in matched_files[:50]:
            print("  %s  ×%d%s" % (f["path"], f["count"], "（已写入）" if f["applied"] else ""))
        if len(matched_files) > 50:
            print("  … 共 %d 个文件，仅显示前 50 个" % len(matched_files))
        if not a.apply and total_repl > 0:
            print("  （干跑：未修改文件；确认后加 --apply）")
        if a.apply and a.backup:
            print("  已为修改的文件生成 .bak 备份")
    return 0


if __name__ == "__main__":
    sys.exit(main())