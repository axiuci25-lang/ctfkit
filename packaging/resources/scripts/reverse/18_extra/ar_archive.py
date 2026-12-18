#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ar_archive.py — Unix .a 静态库 / .deb 内部 ar 归档解析（CTFkit 原创 · reverse 扩展 · 第 12 轮）

解析 `!<arch>\\n` 归档：逐个成员（60 字节头：16 字节名 / 12 字节 mtime / uid / gid / mode / 10 字节大小 / `\\n 结束符），
识别 GNU 符号表 `/`、长文件名表 `//`（含 `/0` 引用还原长名）与普通目标文件成员。

用法示例：
    python scripts/reverse/18_extra/ar_archive.py --file libfoo.a
"""
import argparse
import json
import sys

MAGIC = b"!<arch>\n"


def parse(data):
    if not data.startswith(MAGIC):
        raise ValueError("不是 ar 归档（缺 !<arch> 魔数）")
    off = len(MAGIC)
    members, strtab = [], b""
    while off + 60 <= len(data):
        hdr = data[off:off + 60]
        if hdr[58:60] != b"`\n":
            break
        raw_name = hdr[:16].decode("latin1")
        name = raw_name.rstrip()
        try:
            size = int(hdr[48:58].decode("latin1").strip() or "0")
        except ValueError:
            break
        mtime = hdr[16:28].decode("latin1").strip()
        doff = off + 60
        payload = data[doff:doff + size]
        kind = "member"
        if name == "//":
            strtab = payload
            kind = "strtab"
        elif name in ("/", "/SYM64/"):
            kind = "symtab"
        elif name.startswith("/") and name[1:].isdigit():
            idx = int(name[1:])
            end = strtab.find(b"/\n", idx)
            if end > idx:
                name = strtab[idx:end].decode("latin1")
        elif name.startswith("#1/"):
            ln = int(name[3:])
            name = payload[:ln].split(b"\x00")[0].decode("latin1", "replace")
            kind = "member-bsd"
        else:
            name = name.rstrip("/")
        members.append({"name": name, "size": size, "offset": doff, "kind": kind, "mtime": mtime})
        off = doff + size + (size % 2)
    return {"members": members, "count": len(members),
            "object_count": sum(1 for m in members if m["kind"].startswith("member")),
            "has_symbol_table": any(m["kind"] == "symtab" for m in members)}


def main():
    ap = argparse.ArgumentParser(description="解析 .a 静态库/ar 归档：成员名、大小、偏移、类型（symtab/strtab/member）",
                                 epilog="示例: ar_archive.py --file libfoo.a")
    ap.add_argument("--file", required=True, help=".a / .deb 内的 ar 文件路径")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        data = open(a.file, "rb").read()
    except OSError as e:
        print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件")
        return 2
    try:
        info = parse(data)
    except Exception as e:
        msg = "解析失败: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    out = {"ok": True, "file": a.file, **info}
    log = ["[ar] %s 共 %d 个条目（对象文件 %d 个，符号表=%s）" % (a.file, info["count"], info["object_count"], info["has_symbol_table"])]
    for m in info["members"]:
        log.append("  %-10s %-32s size=%-6d off=0x%X" % (m["kind"], m["name"], m["size"], m["offset"]))
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())