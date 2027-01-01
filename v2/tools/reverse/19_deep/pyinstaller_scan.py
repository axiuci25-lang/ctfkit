#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pyinstaller_scan.py — PyInstaller CArchive 解包索引 / 内容扫描（beta3）。

定位可执行文件尾部（或内嵌偏移）的 MEI cookie，解析 TOC 条目（脚本/模块/二进制/数据），
尝试对 zlib 压缩条目解压并在内存中扫描 flag、Python 源目录线索；可选 --extract --out DIR
安全释放条目（便于后续 rev_pyc_info / strings_scan）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from revdeep_common import emit, error_out, find_flags, read_file, uniq_keep  # noqa: E402

MAGIC = b"MEI\014\013\012\013\016"
COOKIE_SIZE = 88  # magic[8] + 4*u32 + pylibname[64]


def _find_cookie(raw):
    pos = raw.rfind(MAGIC)
    if pos >= 0:
        return pos
    # 极端：被附加数据推后 / 嵌入更早位置
    return raw.find(MAGIC)


def _parse_toc_at(raw, pos, end, package_start, max_entries=4096):
    """从 pos 开始读取 TOC，返回 entries 或 None（严格校验）。"""
    entries = []
    p = pos
    while p < end and len(entries) < max_entries:
        if p + 17 > end:
            return None
        entry_size, entry_pos, cmprsd, uncmp, typecode = struct.unpack_from(">IIIIB", raw, p)
        if entry_size < 18 or p + entry_size > end + 1:
            return None
        name_raw = raw[p + 17:p + entry_size]
        nul = name_raw.find(b"\x00")
        if nul < 0:
            if len(name_raw) == 0:
                return None
            name_raw = name_raw
        else:
            name_raw = name_raw[:nul]
        try:
            name = name_raw.decode("utf-8", "strict")
        except UnicodeDecodeError:
            return None
        if not name or any(ord(c) < 32 for c in name) or len(name) > 512:
            return None
        tc = chr(typecode)
        if tc not in "smMzbdxoZ":
            return None
        data_abs = package_start + entry_pos
        if entry_pos < 0 or data_abs < 0 or data_abs + cmprsd > len(raw) + 1:
            return None
        entries.append({
            "name": name, "type": tc, "entry_size": entry_size,
            "data_offset": data_abs, "compressed_size": cmprsd, "uncompressed_size": uncmp,
            "offset_in_package": entry_pos,
        })
        p += entry_size
        if len(entries) and p == end:
            break
        # 末尾允许一个 NUL padding
        if p == end - 1 and raw[p:p + 1] == b"\x00":
            p += 1
            break
    if not entries and end > pos:
        return None
    return entries


def _decompress_entry(raw, e, max_bytes):
    """解压/读取条目，返回 bytes 或 (b'', error)。"""
    if e["data_offset"] < 0 or e["data_offset"] + e["compressed_size"] > len(raw):
        return b"", "offset out of range"
    blob = raw[e["data_offset"]:e["data_offset"] + e["compressed_size"]]
    if e["compressed_size"] == e["uncompressed_size"]:
        data = blob
    else:
        try:
            dec = zlib.decompressobj()
            data = dec.decompress(blob, max_bytes + 1)
            if len(data) > max_bytes:
                data = data[:max_bytes]
        except zlib.error as ex:
            return b"", "zlib: %s" % ex
    if len(data) > max_bytes:
        data = data[:max_bytes]
    return data, ""


def _safe_out_path(out_dir, name):
    n = name.replace("\\", "/").lstrip("/")
    parts = [x for x in n.split("/") if x not in ("", ".", "..")]
    if not parts:
        return None
    target = os.path.abspath(os.path.join(out_dir, *parts))
    root = os.path.abspath(out_dir)
    if not (target == root or target.startswith(root + os.sep)):
        return None
    return target


def main():
    ap = argparse.ArgumentParser(description="PyInstaller CArchive 索引解析 / 内容扫描 / 可选释放")
    ap.add_argument("--file", required=True, help="PyInstaller 打包的 exe/elf/bin")
    ap.add_argument("--max-mb", type=float, default=128, help="最多读取多少 MB（默认 128）")
    ap.add_argument("--max-entry-kb", type=int, default=1024, help="单条目解压/扫描上限 KB（默认 1024）")
    ap.add_argument("--extract", action="store_true", help="释放扫描到的条目到 --out 目录")
    ap.add_argument("--out", default="", help="释放目录（仅 --extract 时使用）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        raw = read_file(a.file, int(a.max_mb * 1024 * 1024))
    except OSError as e:
        return error_out("读不到文件：%s" % e, a.json)

    cookie = _find_cookie(raw)
    if cookie < 0 or cookie + COOKIE_SIZE > len(raw):
        return error_out("未找到 PyInstaller MEI cookie（可能不是 PyInstaller 打包或超出 --max-mb）", a.json)
    package_len, toc_offset, toc_len, pyvers = struct.unpack_from(">IIII", raw, cookie + 8)
    pylibname = raw[cookie + 24:cookie + 88].split(b"\x00", 1)[0].decode("utf-8", "replace")
    if toc_len <= 0 or toc_len > len(raw) or package_len <= 0:
        return error_out("PyInstaller cookie 字段非法（package_len=%d toc_len=%d）" % (package_len, toc_len), a.json)

    # 候选 package_start / toc 位置：PyInstaller 不同版本/附加数据下均有差异，按 TOC 结构校验选定。
    starts = []
    starts.append(cookie + COOKIE_SIZE - package_len)
    starts.append(0)
    starts.append(cookie - package_len)
    seen = set()
    chosen = None
    for ps in starts:
        if ps < 0 or ps > len(raw):
            continue
        cand_toc = ps + toc_offset
        if cand_toc in seen:
            continue
        seen.add(cand_toc)
        for tpos in (cand_toc, cookie - toc_len + toc_offset):
            if tpos < 0 or tpos + toc_len > len(raw):
                continue
            entries = _parse_toc_at(raw, tpos, tpos + toc_len, ps)
            if entries:
                chosen = (ps, tpos, entries)
                break
        if chosen:
            break
    if not chosen:
        return error_out("MEI cookie 已找到但 TOC 解析失败（toc_offset=%d toc_len=%d）" % (toc_offset, toc_len), a.json)
    package_start, toc_start, entries = chosen

    max_entry = int(a.max_entry_kb) * 1024
    out_dir = os.path.abspath(a.out) if a.out else ""
    if a.extract and out_dir:
        os.makedirs(out_dir, exist_ok=True)
    all_flags = []
    extracted = []
    entries_out = []
    for e in entries:
        data, err = _decompress_entry(raw, e, max_entry)
        fl = find_flags(data) if data else []
        all_flags.extend(fl)
        item = {
            "name": e["name"], "type": e["type"],
            "compressed_size": e["compressed_size"], "uncompressed_size": e["uncompressed_size"],
            "data_offset": e["data_offset"],
        }
        if fl:
            item["flags"] = fl
        if err:
            item["error"] = err
        if e["type"] == "s" and data:
            item["script_preview"] = data[:160].decode("utf-8", "replace").replace("\x00", " ")
        if a.extract and out_dir and data and not err:
            safe_name = e["name"].replace("\\", "/").lstrip("/")
            target = _safe_out_path(out_dir, safe_name)
            if target:
                try:
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with open(target, "wb") as wf:
                        wf.write(data)
                    extracted.append({"name": e["name"], "out": os.path.relpath(target, out_dir).replace("\\", "/")})
                except OSError:
                    pass
        entries_out.append(item)

    # Python 版本编码：PyInstaller pyvers 常见 38/39/310/311/312/313 → 3.x
    pyver_hint = ""
    if pyvers:
        s = str(pyvers)
        if len(s) == 2:
            pyver_hint = "3.%d" % (pyvers - 300)
        elif len(s) == 3 and s.startswith("3"):
            pyver_hint = "3.%d" % (pyvers - 300)
        else:
            pyver_hint = str(pyvers)
    flags = uniq_keep(all_flags)
    obj = {
        "ok": True,
        "file": a.file,
        "format": "pyinstaller",
        "cookie_offset": cookie,
        "package_start": package_start,
        "package_length": package_len,
        "toc_start": toc_start,
        "toc_length": toc_len,
        "pyvers": pyvers,
        "python_version": pyver_hint,
        "pylibname": pylibname,
        "entry_count": len(entries_out),
        "entries": entries_out,
        "flags": flags,
        "extracted": extracted,
        "hint": "脚本/字节码可 --extract 释放后交给 rev_pyc_info / rev_decompiler；PDG/压缩模块需对应 Python 版本反编译",
    }
    log = [
        "[PyInstaller] %s → cookie@0x%X package@0x%X TOC@0x%X，%d 个条目，Python≈%s（pyvers=%d）" % (
            a.file, cookie, package_start, toc_start, len(entries_out), pyver_hint or "?", pyvers),
        "  pylibname=" + (pylibname or "-"),
    ]
    for e in entries_out:
        mark = "  [flag]" if e.get("flags") else ""
        log.append("  %-38s type=%s %8d→%8d B%s" % (e["name"][:38], e["type"], e["compressed_size"], e["uncompressed_size"], mark))
        if e.get("script_preview"):
            log.append("      " + e["script_preview"][:100])
    if flags:
        log.append("  FLAGS: " + ", ".join(flags))
    if extracted:
        log.append("  已释放 %d 个条目到 %s" % (len(extracted), out_dir))
    return emit(obj, a.json, log)


if __name__ == "__main__":
    sys.exit(main())
