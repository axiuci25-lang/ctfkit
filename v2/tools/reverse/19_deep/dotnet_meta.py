#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dotnet_meta.py — .NET / CLR 程序集元数据（BSJB）解析与用户字符串提取（beta3）。

支持 PE (.exe/.dll) 或裸元数据：定位 BSJB 元数据根，解析 stream headers，
提取 #Strings 标识符、#US 用户字符串（UTF-16LE，含 flag 常藏处）、#GUID 数量，
并在全文件范围内搜索 flag 候选。仅静态读取，不加载/执行程序集。
"""
from __future__ import annotations

import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from revdeep_common import emit, error_out, find_flags, printable_runs, read_file, uniq_keep, utf16le_runs  # noqa: E402

BSJB = b"BSJB"


def _u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def _read_compressed_uint(data, pos, end):
    """ECMA-335 压缩无符号整数；返回 (value, new_pos) 或 (None, pos)。"""
    if pos >= end:
        return None, pos
    b0 = data[pos]
    if (b0 & 0x80) == 0:
        return b0, pos + 1
    if (b0 & 0xC0) == 0x80:
        if pos + 2 > end:
            return None, pos
        return ((b0 & 0x3F) << 8) | data[pos + 1], pos + 2
    if (b0 & 0xE0) == 0xC0:
        if pos + 4 > end:
            return None, pos
        return ((b0 & 0x1F) << 24) | (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3], pos + 4
    return None, pos


def _parse_us_heap(chunk, max_strings=200):
    """解析 #US 堆：连续 [compressed len][utf16le bytes incl terminal byte]。"""
    out = []
    pos = 0
    end = len(chunk)
    while pos < end and len(out) < (max_strings or 100000):
        if chunk[pos] == 0:
            pos += 1
            continue
        length, npos = _read_compressed_uint(chunk, pos, end)
        if length is None or length <= 0 or npos + length > end:
            pos += 1
            continue
        payload = chunk[npos:npos + length]
        pos = npos + length
        # 末尾 1 字节是终端标志；实际字符数据为 payload[:-1]
        body = payload[:-1] if payload else b""
        if len(body) % 2:
            body = body[:-1]
        try:
            text = body.decode("utf-16-le", "replace")
        except Exception:
            continue
        text = "".join(ch if (32 <= ord(ch) < 127 or ord(ch) > 127 and ch.isprintable()) else " " for ch in text)
        text = text.strip()
        if len(text) >= 2:
            out.append(text[:500])
    return out


def parse_metadata_at(raw, start):
    if start < 0 or start + 20 > len(raw):
        return None
    if raw[start:start + 4] != BSJB:
        return None
    major, minor = struct.unpack_from("<HH", raw, start + 4)
    ver_len = _u32(raw, start + 12)
    if ver_len <= 0 or ver_len > 512 or start + 16 + ver_len + 4 > len(raw):
        return None
    ver_bytes = raw[start + 16:start + 16 + ver_len]
    version = ver_bytes.split(b"\x00", 1)[0].decode("ascii", "replace")
    p = start + 16 + ver_len
    flags = _u16(raw, p)
    p += 2
    streams_count = _u16(raw, p)
    p += 2
    if streams_count <= 0 or streams_count > 64:
        return None
    streams = []
    ok = True
    for _ in range(streams_count):
        if p + 8 > len(raw):
            ok = False
            break
        soff, ssize = struct.unpack_from("<II", raw, p)
        p += 8
        # stream name：NUL 结尾，4 字节对齐
        nul = raw.find(b"\x00", p, min(len(raw), p + 64))
        if nul < 0:
            ok = False
            break
        name = raw[p:nul].decode("ascii", "replace")
        p = nul + 1
        while p % 4 != 0:
            p += 1
        streams.append({"name": name, "offset": start + soff, "size": ssize, "header_name": name})
    if not ok or not streams:
        return None
    # 校验所有 stream 越界：允许末尾被截断但主 stream 必须合法
    valid_streams = []
    for s in streams:
        if s["size"] >= 0 and 0 <= s["offset"] <= len(raw) and s["offset"] + s["size"] <= len(raw):
            valid_streams.append(s)
    if not any(s["name"] in ("#~", "#-", "#Strings", "#US") for s in valid_streams):
        return None
    return {
        "start": start, "major": major, "minor": minor, "version": version,
        "flags": flags, "streams": valid_streams,
    }


def analyze(raw, max_strings=200):
    idx = raw.find(BSJB)
    meta = None
    errors = []
    while idx >= 0:
        try:
            meta = parse_metadata_at(raw, idx)
        except Exception as e:  # noqa: BLE001
            errors.append(str(e))
            meta = None
        if meta:
            break
        idx = raw.find(BSJB, idx + 4)
    if not meta:
        return {"ok": False, "error": "未找到合法 BSJB 元数据根（可能不是 .NET 程序集或元数据损坏）"}

    streams_by_name = {s["name"]: s for s in meta["streams"]}
    strings = []
    user_strings = []
    if "#Strings" in streams_by_name:
        st = streams_by_name["#Strings"]
        chunk = raw[st["offset"]:st["offset"] + st["size"]]
        for seg in chunk.split(b"\x00"):
            if len(seg) >= 2:
                try:
                    t = seg.decode("utf-8", "strict")
                except UnicodeDecodeError:
                    continue
                if all(32 <= ord(c) < 127 for c in t):
                    strings.append(t)
    if "#US" in streams_by_name:
        st = streams_by_name["#US"]
        chunk = raw[st["offset"]:st["offset"] + st["size"]]
        user_strings = _parse_us_heap(chunk, max_strings)
    if not user_strings:
        user_strings = utf16le_runs(raw, 4, max_strings or 300)

    flags = uniq_keep(find_flags(raw) + find_flags("\n".join(user_strings).encode("utf-8", "ignore")))
    return {
        "ok": True,
        "kind": "dotnet",
        "metadata_start": meta["start"],
        "metadata_version": meta["version"],
        "metadata_runtime_version": "%d.%d" % (meta["major"], meta["minor"]),
        "streams": [{"name": s["name"], "offset": s["offset"], "size": s["size"]} for s in meta["streams"]],
        "stream_names": [s["name"] for s in meta["streams"]],
        "string_count": len(strings),
        "strings": strings[:max_strings] if max_strings else strings,
        "user_string_count": len(user_strings),
        "user_strings": user_strings[:max_strings] if max_strings else user_strings,
        "flags": flags,
        "notes": [
            ".NET 方法逻辑请由 ILSpy/dnSpy 反编译；本工具只做元数据与字符串静态提取。",
            "flag 常见于 #US 用户字符串或嵌入资源，可继续用 strings_scan / secret_scan。",
        ],
    }


def main():
    ap = argparse.ArgumentParser(description=".NET 元数据 (BSJB) 解析：#Strings / #US 用户字符串 / flag 提取")
    ap.add_argument("--file", required=True, help=".exe/.dll 或裸元数据文件")
    ap.add_argument("--max-mb", type=float, default=64, help="最多读取多少 MB（默认 64）")
    ap.add_argument("--max-strings", type=int, default=200, help="最多返回多少条字符串（默认 200，0=全部）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        raw = read_file(a.file, int(a.max_mb * 1024 * 1024))
    except OSError as e:
        return error_out("读不到文件：%s" % e, a.json)
    info = analyze(raw, a.max_strings)
    if not info.get("ok"):
        return error_out(info.get("error", "解析失败"), a.json)
    info["file"] = a.file
    log = [
        "[.NET] %s → 元数据 %s（%d 个 stream：%s）" % (a.file, info["metadata_version"], len(info["streams"]), ", ".join(info["stream_names"])),
        "  #Strings: %d 条；#US 用户字符串: %d 条" % (info["string_count"], info["user_string_count"]),
    ]
    for s in info["user_strings"][:20]:
        log.append("  us: " + s[:140])
    if not info["user_strings"]:
        for s in info["strings"][:15]:
            log.append("  str: " + s[:120])
    if info["flags"]:
        log.append("  FLAGS: " + ", ".join(info["flags"]))
    return emit(info, a.json, log)


if __name__ == "__main__":
    sys.exit(main())
