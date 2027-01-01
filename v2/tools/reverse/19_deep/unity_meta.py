#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""unity_meta.py — Unity IL2CPP global-metadata.dat 解析 / Unity 载体探测（beta3）。

支持：
  * 原始 global-metadata.dat（sanity 0xFAB11BAF）：读取版本与字符串表、字面量串，提取 flag 候选
  * APK：定位 assets/bin/Data/Managed/Metadata/global-metadata.dat 并解析，同时列出 libil2cpp.so/libunity.so
  * 其他二进制（PE/ELF）：仅报告 Unity 特征与可提取的 flag，不反序列化 IL2CPP 代码
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import struct
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from revdeep_common import emit, error_out, find_flags, printable_runs, read_file, uniq_keep, utf16le_runs  # noqa: E402

SANITY = 0xFAB11BAF


def _sanitize_strings(raw):
    out = []
    for s in raw.split(b"\x00"):
        if len(s) < 2:
            continue
        try:
            t = s.decode("utf-8", "strict")
        except UnicodeDecodeError:
            continue
        if all(32 <= ord(ch) < 127 for ch in t):
            out.append(t)
    return out


def parse_metadata(raw, max_strings=200):
    """解析 global-metadata.dat；返回 dict（ok false 带 error）。"""
    if len(raw) < 16:
        return {"ok": False, "error": "文件过短，不像 global-metadata.dat（仅 %d 字节）" % len(raw)}
    sanity, version = struct.unpack_from("<II", raw, 0)
    if sanity != SANITY:
        return {"ok": False, "error": "sanity=0x%08X != 0xFAB11BAF" % sanity}
    info = {
        "ok": True,
        "version": int(version),
        "header_fields": [],
        "string_count": 0,
        "strings": [],
        "literal_count": 0,
        "string_literals": [],
        "flags": find_flags(raw),
    }
    # v24+：sanity/version 后第 5、6 个 u32 对为 stringOffset/stringSize（字节偏移 24/28），
    # 第 3、4 对为 stringLiteralOffset/Size（16/20），第 7 对为 stringLiteralData（? 实际版本有差异）
    # 这里按字节偏移 24/28 读取字符串表，并校验边界；任何异常都不影响 flag 与 raw strings 提取。
    header = raw[: min(len(raw), 256)]
    info["header_fields"] = [struct.unpack_from("<I", header, i)[0] for i in range(0, min(len(header), 64), 4)]
    str_off = str_size = 0
    if version >= 24 and len(raw) >= 32:
        str_off, str_size = struct.unpack_from("<II", raw, 24)
        if not (0 < str_off < len(raw) and 0 < str_size <= len(raw) - str_off):
            # 某些版本/修改版布局不同：按常见偏移候选再试
            for off in (16, 20, 32, 36, 40, 44):
                if off + 8 <= len(raw):
                    o, s = struct.unpack_from("<II", raw, off)
                    if 0 < o < len(raw) and 0 < s <= len(raw) - o and (o % 4 == 0):
                        # 只接受区域里大多数为可打印/NUL 的候选
                        chunk = raw[o:o + min(s, 4096)]
                        if chunk and sum(1 for b in chunk if b == 0 or 32 <= b < 127) / len(chunk) > 0.85:
                            str_off, str_size = o, s
                            break
    if str_off and str_size:
        chunk = raw[str_off:str_off + min(str_size, 16 * 1024 * 1024)]
        strings = _sanitize_strings(chunk)
        info["string_table"] = {"offset": str_off, "size": str_size}
        info["string_count"] = len(strings)
        info["strings"] = strings[:max_strings] if max_strings else strings
        info["flags"] = uniq_keep(info["flags"] + find_flags(chunk))
    else:
        all_strings = printable_runs(raw, 3, max_strings or 200)
        info["string_count"] = len(all_strings)
        info["strings"] = all_strings
        info["note"] = "该版本/布局未能定位字符串表，已回退全文件可打印串提取"

    # 字面量串：IL2CPP 不同版本的 stringLiteral 表头布局差异较大，
    # 这里统一从元数据全量数据里抽取可打印 UTF-8 与 UTF-16LE 串作为字面量线索（不依赖版本布局）。
    literals = []
    lit_seen = set()
    for s in printable_runs(raw, 6, 400) + utf16le_runs(raw, 5, 200):
        if s not in lit_seen and not s.startswith(("res://", "http://", "https://")):
            lit_seen.add(s)
            literals.append(s)
    info["literal_count"] = len(literals)
    info["string_literals"] = literals[:max_strings] if max_strings else literals
    if not info["flags"]:
        info["flags"] = uniq_keep(find_flags("\n".join(info["strings"] + info["string_literals"]).encode("utf-8", "ignore")))
    return info


def _unity_entries(zf):
    entries = []
    for n in zf.namelist():
        low = n.lower()
        if ("libil2cpp" in low or "libunity" in low or "unityplayer" in low
                or low.endswith("global-metadata.dat") or "/assets/bin/data/" in "/" + low
                or "globalgamemanagers" in low):
            entries.append({"name": n, "size": zf.getinfo(n).file_size})
    return entries


def main():
    ap = argparse.ArgumentParser(description="Unity IL2CPP global-metadata.dat 解析与 Unity 载体探测")
    ap.add_argument("--file", required=True, help="global-metadata.dat / APK / PE / ELF / 任意二进制")
    ap.add_argument("--max-mb", type=float, default=128, help="最多读取多少 MB（默认 128）")
    ap.add_argument("--max-strings", type=int, default=200, help="最多返回多少条字符串（默认 200，0=全部）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    try:
        raw = read_file(a.file, int(a.max_mb * 1024 * 1024))
    except OSError as e:
        return error_out("读不到文件：%s" % e, a.json)

    suffix = os.path.splitext(a.file)[1].lower()
    unity_entries = []
    meta_raw = None
    meta_from = ""
    kind = "binary"

    if raw[:4] == struct.pack("<I", SANITY):
        kind = "metadata"
        meta_raw = raw
        meta_from = "raw"
    elif suffix in (".apk", ".zip") or raw[:2] == b"PK":
        kind = "apk"
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                unity_entries = _unity_entries(zf)
                names = [n for n in zf.namelist() if n.lower().endswith("global-metadata.dat")]
                if names:
                    meta_raw = zf.read(names[0])
                    meta_from = names[0]
        except Exception as e:  # noqa: BLE001
            return error_out("APK/ZIP 读取失败：%s" % e, a.json)
    else:
        # 二进制内嵌 metadata（少见）或仅 Unity 特征
        idx = raw.find(struct.pack("<I", SANITY))
        if idx >= 0:
            meta_from = "embedded@0x%X" % idx
            cand = raw[idx:]
            info = parse_metadata(cand, a.max_strings)
            if info.get("ok"):
                meta_raw = cand
                kind = "embedded_metadata"
        if meta_raw is None:
            ev = []
            for name, needle in [
                ("UnityPlayer", b"UnityPlayer"), ("il2cpp", b"il2cpp"),
                ("global-metadata.dat", b"global-metadata.dat"),
                ("UnityEngine", b"UnityEngine"), ("mono", b"mono"),
            ]:
                if needle in raw:
                    ev.append(name)
            obj = {
                "ok": True, "file": a.file, "kind": "binary", "unity": bool(ev),
                "metadata_found": False, "evidence": ev, "flags": find_flags(raw),
                "hint": "若是 APK/Unity 数据目录，请直接传 APK 或提取 assets/bin/Data/Managed/Metadata/global-metadata.dat 再分析",
            }
            log = ["[Unity] %s：未直接解析到 global-metadata.dat；Unity 特征=%s" % (a.file, ev or "无")]
            if obj["flags"]:
                log.append("  FLAGS: " + ", ".join(obj["flags"]))
            return emit(obj, a.json, log)

    info = parse_metadata(meta_raw, a.max_strings)
    if not info.get("ok"):
        obj = {
            "ok": False, "file": a.file, "kind": kind, "unity": bool(unity_entries),
            "metadata_source": meta_from, "error": info.get("error", "metadata 解析失败"),
            "unity_entries": unity_entries, "flags": find_flags(meta_raw or b""),
        }
        return emit(obj, a.json, ["[!] Unity metadata 解析失败：%s" % obj["error"]]) or 2

    obj = {
        "ok": True, "file": a.file, "kind": kind, "unity": True,
        "metadata_found": True, "metadata_source": meta_from,
        "version": info["version"], "unity_entries": unity_entries,
        "string_count": info["string_count"], "strings": info["strings"],
        "literal_count": info["literal_count"], "string_literals": info["string_literals"],
        "flags": info["flags"], "notes": info.get("note", ""),
        "hint": "类/方法名在 strings 中；明文 flag 常在 string_literals 或 user strings 里；AOT 逻辑请用 Ghidra 分析 libil2cpp.so",
    }
    log = ["[Unity] %s → metadata v%d（来自 %s）" % (a.file, info["version"], meta_from)]
    if unity_entries:
        log.append("  Unity 条目: " + ", ".join(e["name"] for e in unity_entries[:12]))
    log.append("  字符串表 %d 条 / 字面量串 %d 条" % (info["string_count"], info["literal_count"]))
    for s in info["strings"][:12]:
        log.append("  str: " + s[:120])
    if info["flags"]:
        log.append("  FLAGS: " + ", ".join(info["flags"]))
    return emit(obj, a.json, log)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
