#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_dex_strings.py — DEX 字符串表提取：从 classes*.dex 抠全部字符串并标 flag/URL/IP/关键词（CTFkit · Mobile 原创 · 第 22 轮）

DEX 头固定 112 字节：魔数 `dex\\n035/037/038/039\\x00`，偏移 56 的 u32 = string_ids_size，偏移 60 = string_ids_off；
string_ids 是 u32 偏移数组，指向 string_data_item（ULEB128 长度 + MUTF-8 字符串 + \\0）。
本工具直接按这套结构把字符串表读出来（--grep 过滤、--max 限制输出量），并汇总命中 flag 形态 / URL / IP 的字符串。
输入可以是 .dex，也可以是 APK（自动遍历内部所有 .dex）。

用法示例：
    python scripts/mobile/mob_dex_strings.py --file classes.dex
    python scripts/mobile/mob_dex_strings.py --file app.apk --grep http --json
"""
import argparse
import json
import os
import re
import struct
import sys
import zipfile

FLAG_RE = re.compile(r"(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}]{1,120}\}", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>]{4,200}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def read_uleb128(data: bytes, off: int):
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
        raise ValueError("不是 DEX 文件（魔数应为 dex\\n）")
    version = data[4:8].decode("latin-1").rstrip("\x00")
    str_ids_size, str_ids_off = struct.unpack("<II", data[56:64])
    if str_ids_off + str_ids_size * 4 > len(data):
        raise ValueError("string_ids 越界（文件损坏或 header 不对）")
    out = []
    for i in range(str_ids_size):
        (soff,) = struct.unpack("<I", data[str_ids_off + i * 4:str_ids_off + i * 4 + 4])
        if soff >= len(data):
            continue
        _ulen, p = read_uleb128(data, soff)
        end = data.find(b"\x00", p)
        if end < 0:
            end = len(data)
        raw = data[p:end].replace(b"\xc0\x80", b"\x00")
        out.append(raw.decode("utf-8", "replace"))
    return version, out


def main():
    ap = argparse.ArgumentParser(description="DEX 字符串表提取（支持 .dex 或 APK 内全部 dex）：--grep 过滤 + flag/URL/IP 汇总",
                                 epilog="示例: mob_dex_strings.py --file app.apk --json")
    ap.add_argument("--file", required=True, help=".dex 文件或 APK（zip）")
    ap.add_argument("--grep", default="", help="只列包含该关键词（不区分大小写）的字符串")
    ap.add_argument("--max", type=int, default=200, help="strings 最多列出多少条（默认 200）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    dex_blobs = []
    try:
        if zipfile.is_zipfile(a.file):
            with zipfile.ZipFile(a.file) as z:
                # 只读 APK 根目录的 classes*.dex（assets/ 里伪装成 .dex 的文件不是标准 DEX，交给 mob_apk_parts 标可疑）
                for n in z.namelist():
                    if n.lower().endswith(".dex") and "/" not in n:
                        dex_blobs.append((n, z.read(n)))
            if not dex_blobs:
                return fail("APK 里没有 .dex 文件")
        else:
            with open(a.file, "rb") as f:
                dex_blobs.append((os.path.basename(a.file), f.read()))
    except Exception as e:
        return fail("读取失败: %s" % e)
    all_strings, versions, per_dex = [], [], []
    try:
        for name, blob in dex_blobs:
            ver, strs = dex_strings(blob)
            versions.append(ver)
            per_dex.append({"dex": name, "strings": len(strs)})
            all_strings.extend(strs)
    except ValueError as e:
        return fail("DEX 解析失败: %s" % e)
    uniq = list(dict.fromkeys(all_strings))
    grep = a.grep.strip().lower()
    shown = [s for s in uniq if (not grep or grep in s.lower())][:max(1, a.max)]
    flags = sorted({m for s in uniq for m in FLAG_RE.findall(s)})
    urls = sorted({m for s in uniq for m in URL_RE.findall(s)})
    ips = sorted({m for s in uniq for m in IP_RE.findall(s)})
    log = ["[DEX 字符串] %d 个 dex（版本 %s），字符串 %d 条（去重 %d）" % (len(dex_blobs), ",".join(sorted(set(versions))), len(all_strings), len(uniq))]
    for p in per_dex:
        log.append("  %s: %d 条" % (p["dex"], p["strings"]))
    if flags:
        log.append("  [!] flag 形态: %s" % ", ".join(flags))
    if urls:
        log.append("  URL(%d): %s" % (len(urls), ", ".join(urls[:8])))
    if ips:
        log.append("  IP(%d): %s" % (len(ips), ", ".join(ips[:8])))
    if grep:
        log.append("  grep %r 命中（前 %d 条）:" % (a.grep, len(shown)))
        for s in shown[:40]:
            log.append("    " + s[:160])
    payload = {"ok": True, "dex_count": len(dex_blobs), "versions": sorted(set(versions)), "string_count": len(all_strings),
               "unique_count": len(uniq), "strings": shown, "flags": flags, "urls": urls, "ips": ips, "per_dex": per_dex}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())