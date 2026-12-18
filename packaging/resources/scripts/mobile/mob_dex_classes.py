#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_dex_classes.py — DEX 类名清单：从字符串表提取 `L…;` 类描述符，按包统计 + 敏感 API 类引用（CTFkit · Mobile 原创 · 第 23 轮）

DEX 字符串表里除了普通字符串还有类型描述符（`Lcom/example/Foo;`、`Landroid/telephony/TelephonyManager;`）。
本工具按 DEX 头（string_ids_size/off）读出字符串表 → 过滤类描述符 → 按包名（最后一段 / 之前的路径）统计数量，
并标出敏感类引用（telephony / webkit / DexClassLoader / reflect / javax.crypto / Environment / Runtime / ProcessBuilder / ClassLoader 等）。
支持 .dex 或 APK 根目录 classes*.dex；--grep 只看类名含关键词的（比如某个包名）。

用法示例：
    python scripts/mobile/mob_dex_classes.py --file classes.dex
    python scripts/mobile/mob_dex_classes.py --file app.apk --grep example --json
"""
import argparse
import json
import os
import re
import struct
import sys
import zipfile

CLASS_RE = re.compile(r"^L[A-Za-z0-9_$/]+;$")
SENSITIVE = {
    "telephony": re.compile(r"^Landroid/telephony/"),
    "webkit": re.compile(r"^Landroid/webkit/"),
    "dynamic_loader": re.compile(r"DexClassLoader|PathClassLoader|InMemoryDexClassLoader"),
    "reflect": re.compile(r"^Ljava/lang/reflect/"),
    "crypto": re.compile(r"^Ljavax/crypto/|^Ljava/security/"),
    "exec": re.compile(r"^Ljava/lang/Runtime;$|^Ljava/lang/ProcessBuilder;$"),
    "storage": re.compile(r"^Landroid/os/Environment;$|^Landroid/content/SharedPreferences"),
    "sqlite": re.compile(r"^Landroid/database/sqlite/"),
}


def read_uleb128(data, off):
    result, shift = 0, 0
    while off < len(data):
        b = data[off]; off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, off


def dex_strings(data: bytes):
    if len(data) < 0x70 or data[:4] != b"dex\n":
        raise ValueError("不是 DEX 文件")
    size, off = struct.unpack("<II", data[56:64])
    if off + size * 4 > len(data):
        raise ValueError("string_ids 越界")
    out = []
    for i in range(size):
        (soff,) = struct.unpack("<I", data[off + i * 4:off + i * 4 + 4])
        if soff >= len(data):
            continue
        _n, p = read_uleb128(data, soff)
        end = data.find(b"\x00", p)
        if end < 0:
            end = len(data)
        out.append(data[p:end].replace(b"\xc0\x80", b"\x00").decode("utf-8", "replace"))
    return out


def main():
    ap = argparse.ArgumentParser(description="DEX 类名清单：L…; 描述符提取 + 按包统计 + 敏感类引用（.dex 或 APK）",
                                 epilog="示例: mob_dex_classes.py --file app.apk --grep example --json")
    ap.add_argument("--file", required=True, help=".dex 文件或 APK（zip）")
    ap.add_argument("--grep", default="", help="只列类名包含该关键词（不区分大小写）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    blobs = []
    try:
        if zipfile.is_zipfile(a.file):
            with zipfile.ZipFile(a.file) as z:
                for n in z.namelist():
                    if n.lower().endswith(".dex") and "/" not in n:
                        blobs.append((n, z.read(n)))
            if not blobs:
                return fail("APK 里没有根目录 classes*.dex")
        else:
            with open(a.file, "rb") as f:
                blobs.append((os.path.basename(a.file), f.read()))
    except Exception as e:
        return fail("读取失败: %s" % e)
    classes, strings_total = set(), 0
    try:
        for _n, blob in blobs:
            for s in dex_strings(blob):
                strings_total += 1
                if CLASS_RE.match(s):
                    classes.add(s)
    except ValueError as e:
        return fail("DEX 解析失败: %s" % e)
    all_classes = sorted(classes)
    pkgs = {}
    for c in all_classes:
        body = c[1:-1]
        pkg = body.rsplit("/", 1)[0].replace("/", ".") if "/" in body else "(default)"
        pkgs[pkg] = pkgs.get(pkg, 0) + 1
    sens = {}
    for c in all_classes:
        for cat, rx in SENSITIVE.items():
            if rx.search(c):
                sens.setdefault(cat, []).append(c)
    grep = a.grep.strip().lower()
    shown = [c for c in all_classes if not grep or grep in c.lower()]
    top_pkgs = sorted(pkgs.items(), key=lambda x: (-x[1], x[0]))[:15]
    log = ["[DEX 类名] %d 个 dex / 字符串 %d 条 / 类 %d 个 / 包 %d 个" % (len(blobs), strings_total, len(all_classes), len(pkgs))]
    log.append("  Top 包: " + ", ".join("%s(%d)" % (p, n) for p, n in top_pkgs[:8]))
    for cat in sorted(sens):
        items = sens[cat]
        log.append("  敏感引用 %-14s × %d: %s" % (cat, len(items), ", ".join(x[1:-1] for x in items[:4])))
    if grep:
        log.append("  grep %r 命中 %d 个:" % (a.grep, len(shown)))
        for c in shown[:40]:
            log.append("    " + c)
    out = {"ok": True, "dex_count": len(blobs), "string_count": strings_total, "class_count": len(all_classes),
           "package_count": len(pkgs), "top_packages": [{"pkg": p, "count": n} for p, n in top_pkgs],
           "classes": shown[:300], "sensitive_refs": {k: sorted(v) for k, v in sens.items()}}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())