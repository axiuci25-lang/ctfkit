#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""revdeep_common.py — 2.1.0-beta3 Reverse 深度工具共用小函数（仅标准库）。

所有脚本都独立可运行；共用：安全读文件、flag 候选提取、可打印字符串抽取、
JSON/文本输出的统一入口。不联网、不执行目标文件。
"""
from __future__ import annotations

import json
import re
import sys

# 常见 CTF flag 形态：flag{...} / ctf{...} / 赛事前缀{...}；同时保留较宽的标识符前缀，
# 最终由用户/runner 的 flags 解析器复核。排除明显不是 flag 的资源路径（res://xx）。
FLAG_RE = re.compile(
    rb"(?<![A-Za-z0-9_])(?:flag|ctf|ctfshow|nssctf|dasctf|moectf|xyctf|iscc|hfctf|actf|"
    rb"gwht|syc|picocTF|htb|rctf|suctf|bjd|cis|qwb|wdb|n1ctf|starctf|xctf|bugku|"
    rb"hgame|newstar|nctf|gkctf|de1ctf|0ctf|tctf|hitb|seccon|asis|defcon|google)\{[^{}\r\n]{2,200}\}",
    re.I,
)
# 兜底：任意标识符{可打印}，但过滤 res://、md5、url 等常见噪声
GENERIC_FLAG_RE = re.compile(rb"(?<![A-Za-z0-9_/.:-])([A-Za-z0-9_]{2,24})\{([^{}\r\n]{4,160})\}")
FLAG_NOISE_PREFIXES = {
    "res", "user", "uid", "godot", "http", "https", "ftp", "file", "zip", "pck",
    "gd", "script", "node", "path", "scene", "project", "main", "json", "xml",
}


FLAG_RE_TEXT = re.compile(FLAG_RE.pattern.decode("ascii"), re.I)
GENERIC_FLAG_RE_TEXT = re.compile(GENERIC_FLAG_RE.pattern.decode("ascii"))


def find_flags(data):
    """从 bytes 中提取去重后的 flag 候选（含 UTF-16LE 文本，保持出现顺序）。"""
    if not data:
        return []
    out = []
    seen = set()

    def add(s):
        if s not in seen:
            seen.add(s)
            out.append(s)

    def scan_bytes(blob):
        for m in FLAG_RE.finditer(blob):
            add(m.group(0).decode("ascii", "replace"))
        for m in GENERIC_FLAG_RE.finditer(blob):
            prefix = m.group(1).decode("ascii", "replace")
            if prefix.lower() in FLAG_NOISE_PREFIXES or prefix.lower().startswith("res"):
                continue
            # 任意前缀只接受包含下划线/大小写混合或内容里带 _/- 的写法，降低误报
            body = m.group(2)
            if b"_" in body or b"-" in body or prefix.lower() in ("flag", "ctf"):
                add(m.group(0).decode("utf-8", "replace"))

    scan_bytes(data)
    # .NET #US / Windows 资源 / Unity 字面量常是 UTF-16LE：带 NUL 时再按 UTF-16LE 扫一遍（只看前 32MB）。
    # 需要同时尝试偶/奇两个对齐：节区起点落在奇数偏移时，从 0 解码会整体错位。
    if b"\x00" in data:
        limit = 32 * 1024 * 1024
        for shift in (0, 1):
            chunk = data[shift:shift + limit]
            text = chunk.decode("utf-16-le", "ignore")
            for m in FLAG_RE_TEXT.finditer(text):
                add(m.group(0))
            for m in GENERIC_FLAG_RE_TEXT.finditer(text):
                prefix = m.group(1)
                if prefix.lower() in FLAG_NOISE_PREFIXES or prefix.lower().startswith("res"):
                    continue
                body = m.group(2)
                if "_" in body or "-" in body or prefix.lower() in ("flag", "ctf"):
                    add(m.group(0))
    return out


def read_file(path, max_bytes=64 * 1024 * 1024):
    """读文件（限制最大字节数，避免大文件吃内存）。"""
    with open(path, "rb") as f:
        return f.read(int(max_bytes))


def printable_runs(data, min_len=4, limit=200):
    """提取 ASCII 可打印连续串；limit<=0 不限制条数。"""
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % int(min_len), data or b""):
        s = m.group(0).decode("ascii", "replace")
        if len(s) > 400:
            s = s[:400] + "…"
        out.append(s)
        if limit and len(out) >= limit:
            break
    return out


def utf16le_runs(data, min_chars=3, limit=100):
    """提取 UTF-16LE 可打印串（.NET #US / Windows 资源常见）。"""
    out = []
    if len(data) < 2:
        return out
    try:
        text = data[: len(data) - (len(data) % 2)].decode("utf-16-le", "ignore")
    except Exception:
        return out
    for m in re.finditer(r"[\x20-\x7e]{%d,}" % int(min_chars), text):
        s = m.group(0)
        if len(s) > 300:
            s = s[:300] + "…"
        out.append(s)
        if limit and len(out) >= limit:
            break
    return out


def uniq_keep(seq):
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def emit(obj, as_json, text_lines):
    """统一输出：--json 输出 UTF-8 JSON；否则输出人工可读文本行。"""
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=1))
    else:
        print("\n".join(text_lines))
    return 0


def error_out(msg, as_json, code=2):
    if as_json:
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
    else:
        print("[!] " + msg, file=sys.stderr)
    return code


def tail_text(text, max_chars=1200):
    text = (text or "").strip()
    if len(text) <= max_chars:
        return text
    return text[-max_chars:]
