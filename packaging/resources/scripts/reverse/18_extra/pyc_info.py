#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pyc_info.py — .pyc 字节码头解析 + 同版本 code 对象快速提取（CTFkit 原创 · reverse 扩展）

解析 Python 字节码文件（.pyc）头 16 字节：
  magic（4B）→ 对照已知 Python 版本；flags（4B）→ bit0 hash-based / bit1 check_source；
  mtime（4B，时间戳型）+ source_size（4B）
若 magic 与「当前解释器」一致，再用 marshal 读 code 对象（只读不执行）列出 co_names / co_filename / 字符串常量。

用法示例：
    python scripts/reverse/18_extra/pyc_info.py --file chal.pyc
"""
import argparse
import datetime
import importlib.util
import json
import marshal
import struct
import sys

# 已知 magic（小端 4 字节整数 → 版本）；表可能不全，当前解释器总是优先按实际规则判断
MAGIC_TABLE = {
    3413: "3.8", 3425: "3.9", 3439: "3.10", 3495: "3.11", 3531: "3.12", 3571: "3.13", 3622: "3.14",
}


def main():
    ap = argparse.ArgumentParser(description="解析 .pyc 头（magic→版本 / flags / mtime / 源码大小）；magic 匹配当前解释器时列出 code 对象 names",
                                 epilog="示例: pyc_info.py --file chal.pyc")
    ap.add_argument("--file", required=True, help=".pyc 文件路径")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        data = open(a.file, "rb").read()
    except OSError as e:
        print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件")
        return 2
    if len(data) < 16:
        msg = "文件太短（%d 字节），不像 .pyc" % len(data)
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    magic = data[:4]
    magic_int = struct.unpack("<I", magic)[0]
    flags, stamp, size = struct.unpack("<III", data[4:16])
    cur_magic = struct.unpack("<I", importlib.util.MAGIC_NUMBER)[0]
    ver = MAGIC_TABLE.get(magic_int)
    if magic_int == cur_magic:
        ver = "%d.%d" % sys.version_info[:2]
    flags_desc = []
    if flags & 0x1:
        flags_desc.append("hash-based")
    else:
        flags_desc.append("timestamp-based")
    if flags & 0x2:
        flags_desc.append("check_source")
    mtime_str = ""
    if not (flags & 0x1):
        try:
            mtime_str = datetime.datetime.fromtimestamp(stamp).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            mtime_str = ""
    out = {"ok": True, "file": a.file, "magic_hex": magic.hex(), "magic_int": magic_int,
           "version": ver or "unknown", "same_as_current_interpreter": magic_int == cur_magic,
           "current_python": "%d.%d" % sys.version_info[:2], "flags": flags, "flags_desc": flags_desc,
           "mtime": stamp, "mtime_str": mtime_str, "source_size": size}
    if magic_int == cur_magic:
        try:
            code = marshal.loads(data[16:])
            names = list(dict.fromkeys(getattr(code, "co_names", ())))
            consts = [c for c in getattr(code, "co_consts", ()) if isinstance(c, str)][:20]
            out["code"] = {"co_filename": getattr(code, "co_filename", ""), "names": names[:120], "str_consts": consts}
        except Exception as e:
            out["code_error"] = "%s: %s" % (type(e).__name__, e)
    log = ["[pyc] %s  magic=%s (0x%X) → Python %s%s" % (a.file, magic.hex(), magic_int, out["version"],
                                                        "" if out["same_as_current_interpreter"] else "（≠ 当前 %s）" % out["current_python"]),
           "  flags=0x%X (%s)  mtime=%d %s  source_size=%d" % (flags, "/".join(flags_desc), stamp, mtime_str, size)]
    if "code" in out:
        log.append("  co_names: %s" % ", ".join(out["code"]["names"][:40]))
        log.append("  str_consts: %s" % ", ".join(repr(s) for s in out["code"]["str_consts"][:10]))
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())