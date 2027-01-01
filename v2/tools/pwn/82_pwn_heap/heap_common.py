#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""heap_common.py — 2.1.0-beta3 Pwn 堆工具共用的 glibc 版本/特征判断与 flag 提取（仅标准库）。"""
from __future__ import annotations

import re

FLAG_RE = re.compile(
    r"(?:flag|ctf|ctfshow|nssctf|dasctf|moectf|xyctf|iscc|hfctf|actf|gwht|syc|picoctf|htb|"
    r"rctf|suctf|bjd|cis|qwb|wdb|n1ctf|starctf|xctf|bugku|hgame|newstar|nctf|gkctf|de1ctf|"
    r"0ctf|tctf|hitb|seccon|asis|defcon|google)\{[^{}\r\n]{2,200}\}",
    re.I,
)

GLIBC_RELEASE_RE = re.compile(rb"GNU C Library[^\x00\n]{0,160}?release version (\d+)\.(\d+)")
GLIBC_VER_RE = re.compile(rb"GLIBC_2\.(\d+)")


def find_flags(data):
    if isinstance(data, str):
        data = data.encode("utf-8", "ignore")
    if not data:
        return []
    out, seen = [], set()
    for m in FLAG_RE.finditer(data.decode("utf-8", "ignore")):
        s = m.group(0)
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def parse_version(ver):
    """'2.31' / '2.31-0ubuntu9.9' / 'glibc 2.35' → (2, 31)；无法识别返回 None。"""
    if not ver:
        return None
    m = re.search(r"(\d+)\.(\d+)", str(ver))
    if not m:
        return None
    try:
        return int(m.group(1)), int(m.group(2))
    except ValueError:
        return None


def version_from_libc_bytes(data):
    """从 libc.so 文件内容提取 glibc 版本；返回 (version_str, source) 或 ('', '')。"""
    if not data:
        return "", ""
    m = GLIBC_RELEASE_RE.search(data)
    if m:
        return "%d.%d" % (int(m.group(1)), int(m.group(2))), "libc_banner"
    # 有些裁剪 libc 没有 banner：取最大的 GLIBC_2.x 版本需求作为下限
    best = None
    for m in GLIBC_VER_RE.finditer(data):
        v = int(m.group(1))
        if best is None or v > best:
            best = v
    if best is not None:
        return "2.%d(min)" % best, "libc_glibc_version_symbols"
    return "", ""


def features_for_version(ver, safe_linking="auto"):
    """按 glibc 版本推导堆利用相关特性。ver 可为字符串或 tuple；unknown 时保守给 unknown。

    safe_linking: auto/on/off；auto 时按版本 >=2.32 推断，版本未知给 auto。
    """
    t = ver if isinstance(ver, tuple) else parse_version(ver)
    min_only = isinstance(ver, str) and "(min)" in ver
    safe_auto = None
    if t:
        safe_auto = (t >= (2, 32))
    sl_source = "version"
    if safe_linking == "on":
        sl = True
        sl_source = "explicit"
    elif safe_linking == "off":
        sl = False
        sl_source = "explicit"
    else:
        if safe_auto is None:
            sl = None
            sl_source = "unknown（默认按启用处理：glibc ≥ 2.32 的 safe-linking 写法；32-bit 需实测）"
        else:
            sl = safe_auto
    if t is None:
        return {
            "version": str(ver or "unknown"),
            "version_tuple": None,
            "version_source": "unknown",
            "glibc_ge_226": None,
            "glibc_ge_229": None,
            "glibc_ge_230": None,
            "glibc_ge_232": None,
            "glibc_ge_234": None,
            "tcache": None,
            "tcache_key": None,
            "safe_linking": sl,
            "safe_linking_source": sl_source,
            "hooks_available": None,
            "tcache_max_chunk": "0x410（默认 64-bit）",
            "fastbin_max_chunk": "0x80（默认 global_max_fast）",
            "notes": ["glibc 版本未知：safe-linking 按启用写法生成模板，实战前请用 libc 文件或 leaks 确认版本。"],
        }
    notes = []
    tcache = t >= (2, 26)
    tcache_key = t >= (2, 29)
    hooks = t < (2, 34)
    if t >= (2, 34):
        notes.append("glibc ≥ 2.34：__free_hook/__malloc_hook 已移除，不能走经典 hook，需改 stdout/FSOP（_IO_wfile_jumps）/ exit handlers / TLS dtor 等。")
    elif t >= (2, 32):
        notes.append("glibc 2.32–2.33：__free_hook 仍可用，但 tcache/fastbin fd 启用 safe-linking（需 heap 基址/泄露）。")
    elif t >= (2, 29):
        notes.append("glibc 2.29–2.31：tcache 有 key 字段（double free 检查），__free_hook 仍可用，safe-linking 尚未启用。")
    elif t >= (2, 26):
        notes.append("glibc 2.26–2.28：tcache 已引入（优先于 fastbin），无 safe-linking / tcache key。")
    else:
        notes.append("glibc < 2.26：无 tcache，fastbin dup 可直接使用。")
    if min_only:
        notes.append("版本来自 ELF 的 GLIBC_2.xx 版本需求下限（实际运行 libc ≥ 该版本）；请以远端 libc 为准。")
    return {
        "version": str(ver),
        "version_tuple": list(t),
        "version_source": "min_required" if min_only else "exact_or_assumed",
        "glibc_ge_226": t >= (2, 26),
        "glibc_ge_229": t >= (2, 29),
        "glibc_ge_230": t >= (2, 30),
        "glibc_ge_232": t >= (2, 32),
        "glibc_ge_234": t >= (2, 34),
        "tcache": tcache,
        "tcache_key": tcache_key,
        "safe_linking": sl,
        "safe_linking_source": sl_source,
        "hooks_available": hooks,
        "tcache_max_chunk": "0x410（默认 64-bit，7 个/size）",
        "fastbin_max_chunk": "0x80（默认 global_max_fast=0x80，64-bit）",
        "notes": notes,
    }
