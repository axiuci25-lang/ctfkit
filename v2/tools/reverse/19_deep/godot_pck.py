#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""godot_pck.py — Godot .pck 资源包解析 / 内嵌 PCK 定位 / 文本与 flag 提取（beta3）。

支持：
  * 独立 .pck 文件（Godot 3: pack_format=1；Godot 4: pack_format=2）
  * PE/ELF 中内嵌的 PCK（搜索 GDPC 魔数，校验目录）
  * APK/ZIP 内的 *.pck 条目
解析目录项（路径/偏移/大小/MD5/flags），并只读扫描小文件内容里的 flag 与文本线索；
可选 --extract --out DIR 将未加密小条目安全释放到目录（便于再次用 strings_scan/secret_scan）。
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import struct
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from revdeep_common import emit, error_out, find_flags, read_file, uniq_keep  # noqa: E402

MAGIC = b"GDPC"
HEADER_MIN = 88


def _parse_pck(buf, base=0, max_entries=4096, max_scan=2 * 1024 * 1024):
    """解析从 buf[base] 开始的 PCK；返回 dict 或抛 ValueError。"""
    if len(buf) < base + HEADER_MIN or buf[base:base + 4] != MAGIC:
        raise ValueError("缺少 GDPC 魔数")
    p = base + 4
    pack_format = struct.unpack_from("<I", buf, p)[0]
    p += 4
    ver_major, ver_minor, ver_patch = struct.unpack_from("<III", buf, p)
    p += 12

    flags = 0
    file_base = 0
    if pack_format >= 2:
        # Godot 4 头部：format, ver(3), flags, file_base, reserved[16], file_count
        if p + 4 + 8 + 64 + 4 > len(buf):
            raise ValueError("Godot 4 头部过短")
        flags = struct.unpack_from("<I", buf, p)[0]
        p += 4
        file_base = struct.unpack_from("<Q", buf, p)[0]
        p += 8
        p += 64  # reserved[16]
        file_count = struct.unpack_from("<I", buf, p)[0]
        p += 4
        entry_has_flags = True
    else:
        p += 64  # reserved[16]
        file_count = struct.unpack_from("<I", buf, p)[0]
        p += 4
        entry_has_flags = False

    if file_count > max_entries:
        raise ValueError("目录项数量异常：%d（上限 %d）" % (file_count, max_entries))
    if p + file_count * 36 > len(buf) + 4096:  # 目录本身至少 36 字节/项，粗略防越界
        raise ValueError("目录越界：file_count=%d" % file_count)

    files = []
    for _ in range(file_count):
        if p + 4 > len(buf):
            raise ValueError("目录被截断（path_len）")
        path_len = struct.unpack_from("<I", buf, p)[0]
        p += 4
        if path_len == 0 or path_len > 4096 or p + path_len > len(buf):
            raise ValueError("非法 path_len=%d" % path_len)
        raw_path = buf[p:p + path_len]
        p += path_len
        raw_path = raw_path.split(b"\x00", 1)[0]
        path = raw_path.decode("utf-8", "replace")
        need = 8 + 8 + 16 + (4 if entry_has_flags else 0)
        if p + need > len(buf):
            raise ValueError("目录项被截断：%s" % path)
        offset, size = struct.unpack_from("<QQ", buf, p)
        p += 16
        md5 = buf[p:p + 16].hex()
        p += 16
        eflags = struct.unpack_from("<I", buf, p)[0] if entry_has_flags else 0
        if entry_has_flags:
            p += 4
        files.append({
            "path": path, "offset": offset, "size": size, "md5": md5,
            "flags": eflags, "encrypted": bool(eflags & 1) if entry_has_flags else False,
        })

    return {
        "pack_format": pack_format,
        "flags": flags,
        "file_base": file_base,
        "engine_version": "%d.%d.%d" % (ver_major, ver_minor, ver_patch),
        "file_count": file_count,
        "files": files,
        "data_start": p,
    }


def _locate_data_base(buf, pck_base, file_base, toc):
    """确定条目 offset 的基准。独立 PCK 通常相对文件起点；内嵌 PE 可能相对 pck_base 或 file_base。"""
    candidates = []
    if pck_base:
        candidates.append(("pck_base", pck_base))
    candidates.append(("file_start", 0))
    if file_base:
        candidates.append(("file_base", file_base))
    if pck_base and file_base and pck_base + file_base != pck_base:
        candidates.append(("pck_base+file_base", pck_base + file_base))
    for name, base in candidates:
        ok = True
        for e in toc["files"][:64]:
            if e["size"] == 0:
                continue
            pos = base + e["offset"]
            if pos < 0 or pos + min(e["size"], 16) > len(buf):
                ok = False
                break
        if ok:
            return base, name
    return 0, "file_start"


def _scan_entry(buf, base, e, max_scan):
    pos = base + e["offset"]
    size = e["size"]
    if size == 0 or pos < 0 or pos >= len(buf):
        return [], ""
    chunk = buf[pos:pos + min(size, max_scan)]
    flags = find_flags(chunk)
    # 文本线索：仅对文本型后缀或可打印占比高的片段提取（最多 400 字符示例）
    suffix = os.path.splitext(e["path"])[1].lower()
    text_exts = {".gd", ".txt", ".md", ".json", ".cfg", ".csv", ".xml", ".yml", ".yaml", ".ini", ".tres", ".tscn", ".csv"}
    sample = ""
    if suffix in text_exts or (chunk and sum(32 <= b < 127 or b in (9, 10, 13) for b in chunk[:256]) / min(len(chunk), 256) > 0.85):
        sample = chunk.decode("utf-8", "replace")[:400]
    return flags, sample


def _safe_out_path(out_dir, rel):
    rel_clean = rel.replace("\\", "/")
    if rel_clean.startswith("res://"):
        rel_clean = rel_clean[6:]
    rel_clean = rel_clean.lstrip("/")
    parts = [x for x in rel_clean.split("/") if x not in ("", ".", "..")]
    if not parts:
        return None
    target = os.path.abspath(os.path.join(out_dir, *parts))
    root = os.path.abspath(out_dir)
    if not (target == root or target.startswith(root + os.sep)):
        return None
    return target


def analyze_bytes(buf, max_scan=2 * 1024 * 1024):
    """在 buf 中定位并解析 PCK；返回 (toc, base_offset, errors)。"""
    errors = []
    starts = []
    if buf[:4] == MAGIC:
        starts.append(0)
    idx = 4
    while len(starts) < 4:
        j = buf.find(MAGIC, idx)
        if j < 0:
            break
        starts.append(j)
        idx = j + 4
    for base in starts:
        try:
            toc = _parse_pck(buf, base, max_scan=max_scan)
        except Exception as e:  # noqa: BLE001
            errors.append("base=%d: %s" % (base, e))
            continue
        data_base, base_kind = _locate_data_base(buf, base, toc["file_base"], toc)
        toc["pck_base"] = base
        toc["data_base"] = data_base
        toc["data_base_kind"] = base_kind
        return toc, base, errors
    return None, None, errors


def main():
    ap = argparse.ArgumentParser(description="Godot PCK 解析 / 内嵌 PCK 定位 / 文本与 flag 扫描")
    ap.add_argument("--file", required=True, help=".pck 或内嵌 PCK 的 PE/ELF 或 APK/ZIP")
    ap.add_argument("--max-mb", type=float, default=128, help="最多读取多少 MB（默认 128）")
    ap.add_argument("--max-entry-kb", type=int, default=512, help="单条目扫描/提取大小上限 KB（默认 512）")
    ap.add_argument("--extract", action="store_true", help="把未加密小条目释放到 --out 目录")
    ap.add_argument("--out", default="", help="释放目录（仅 --extract 时使用）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    try:
        raw = read_file(a.file, int(a.max_mb * 1024 * 1024))
    except OSError as e:
        return error_out("读不到文件：%s" % e, a.json)

    buffers = []
    suffix = os.path.splitext(a.file)[1].lower()
    if suffix in (".zip", ".apk") or raw[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                names = [n for n in zf.namelist() if n.lower().endswith(".pck")]
                for n in names[:8]:
                    buffers.append((n, zf.read(n)))
        except Exception:
            pass
    buffers.append((a.file, raw))

    toc = None
    found_in = ""
    used_buf = b""
    errs = []
    for label, buf in buffers:
        t, base, e = analyze_bytes(buf)
        errs.extend(e)
        if t:
            toc, found_in, used_buf = t, label, buf
            break
    if not toc:
        return error_out(
            "未找到可解析的 Godot PCK（GDPC）目录：%s" % ("; ".join(errs[:3]) or "无魔数"),
            a.json,
        )

    out_dir = os.path.abspath(a.out) if a.out else ""
    if a.extract and out_dir:
        os.makedirs(out_dir, exist_ok=True)
    max_scan = int(a.max_entry_kb) * 1024
    entries = []
    all_flags = []
    extracted = []
    for e in toc["files"]:
        fl, sample = _scan_entry(used_buf, toc["data_base"], e, max_scan)
        item = dict(e)
        item["flag_hit"] = bool(fl)
        if sample:
            item["text_sample"] = sample
        if fl:
            all_flags.extend(fl)
            item["flags"] = fl
        for k in ("offset", "size"):
            pass
        if a.extract and out_dir and not e["encrypted"] and 0 < e["size"] <= max_scan:
            target = _safe_out_path(out_dir, e["path"])
            if target:
                try:
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    pos = toc["data_base"] + e["offset"]
                    with open(target, "wb") as wf:
                        wf.write(used_buf[pos:pos + e["size"]])
                    extracted.append({"path": e["path"], "out": os.path.relpath(target, out_dir).replace("\\", "/")})
                except OSError:
                    pass
        entries.append(item)

    flags = uniq_keep(all_flags)
    obj = {
        "ok": True,
        "file": a.file,
        "format": "godot_pck",
        "found_in": found_in,
        "pack_format": toc["pack_format"],
        "engine_version": toc["engine_version"],
        "pck_base": toc["pck_base"],
        "data_base": toc["data_base"],
        "data_base_kind": toc["data_base_kind"],
        "file_base": toc["file_base"],
        "file_count": toc["file_count"],
        "encrypted_count": sum(1 for e in toc["files"] if e.get("encrypted")),
        "entries": entries,
        "flags": flags,
        "extracted": extracted,
        "notes": [
            "Godot 4 加密/压缩资源以 flags 标记；本脚本只读不执行任何脚本。",
            "文本脚本/资源已抽样返回 text_sample，可用 --extract 释放后配合 strings_scan。",
        ],
    }
    log = [
        "[Godot PCK] %s → 格式 v%d，引擎 %s，%d 个条目" % (found_in, toc["pack_format"], toc["engine_version"], toc["file_count"]),
        "  pck_base=0x%X data_base=0x%X(%s)" % (toc["pck_base"], toc["data_base"], toc["data_base_kind"]),
    ]
    for e in entries[:80]:
        mark = "  [flag]" if e.get("flag_hit") else ""
        enc = " [enc]" if e.get("encrypted") else ""
        log.append("  %-45s %8d B  off=0x%X  md5=%s%s%s" % (e["path"], e["size"], e["offset"], e["md5"][:8] + "…", enc, mark))
    if len(entries) > 80:
        log.append("  … 其余 %d 项见 JSON" % (len(entries) - 80))
    if flags:
        log.append("  FLAGS: " + ", ".join(flags))
    if extracted:
        log.append("  已释放 %d 个小条目到 %s" % (len(extracted), out_dir))
    return emit(obj, a.json, log)


if __name__ == "__main__":
    sys.exit(main())
