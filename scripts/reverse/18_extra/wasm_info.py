#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wasm_info.py — WebAssembly .wasm 模块解析（CTFkit 原创 · reverse 扩展）

解析 .wasm 二进制：magic \\0asm、version、各个 section（id/名字/字节数）、
import 列表（模块名.字段名+kind）、export 列表（导出名+kind+索引）、函数类型数量。
现代 CTF 里 wasm 逆向题越来越多：先看导入导出了什么函数，再决定用 wasm2wat / wasm-decompile。

用法示例：
    python scripts/reverse/18_extra/wasm_info.py --file add.wasm
"""
import argparse
import json
import struct
import sys

SEC_NAMES = {0: "custom", 1: "type", 2: "import", 3: "function", 4: "table", 5: "memory", 6: "global",
             7: "export", 8: "start", 9: "element", 10: "code", 11: "data", 12: "datacount"}
KINDS = {0: "func", 1: "table", 2: "mem", 3: "global"}


class Cur:
    def __init__(self, b):
        self.b, self.i = b, 0

    def u8(self):
        v = self.b[self.i]; self.i += 1; return v

    def leb(self):
        shift = result = 0
        while True:
            byte = self.b[self.i]; self.i += 1
            result |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                return result
            shift += 7

    def name(self):
        n = self.leb()
        s = self.b[self.i:self.i + n].decode("utf-8", "replace")
        self.i += n
        return s


def main():
    ap = argparse.ArgumentParser(description="解析 .wasm：sections / imports（模块.字段 kind）/ exports（名字 kind 索引）/ type 数",
                                 epilog="示例: wasm_info.py --file add.wasm")
    ap.add_argument("--file", required=True, help=".wasm 文件路径")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        data = open(a.file, "rb").read()
    except OSError as e:
        print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件")
        return 2
    if len(data) < 8 or data[:4] != b"\x00asm":
        msg = "不是 wasm 文件（应有 \\0asm 魔数）"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    version = struct.unpack("<I", data[4:8])[0]
    sections, imports, exports, types_count, funcs = [], [], [], 0, None
    i = 8
    while i < len(data):
        sid = data[i]; i += 1
        c = Cur(data); c.i = i
        size = c.leb(); i = c.i
        payload = data[i:i + size]; i += size
        sections.append({"id": sid, "name": SEC_NAMES.get(sid, "unknown"), "size": size})
        try:
            if sid == 1:
                p = Cur(payload); types_count = p.leb()
            elif sid == 2:
                p = Cur(payload); n = p.leb()
                for _ in range(n):
                    mod, nm, kind = p.name(), p.name(), p.u8()
                    if kind == 0:
                        p.leb()
                    elif kind == 1:
                        p.u8(); p.leb(); p.leb()
                    elif kind == 2:
                        fl = p.u8(); p.leb(); p.leb() if fl & 1 else None
                    elif kind == 3:
                        p.u8(); p.u8()
                    imports.append({"module": mod, "name": nm, "kind": KINDS.get(kind, str(kind))})
            elif sid == 3:
                p = Cur(payload); funcs = p.leb()
            elif sid == 7:
                p = Cur(payload); n = p.leb()
                for _ in range(n):
                    nm, kind, idx = p.name(), p.u8(), p.leb()
                    exports.append({"name": nm, "kind": KINDS.get(kind, str(kind)), "index": idx})
        except Exception:
            pass
    out = {"ok": True, "file": a.file, "version": version, "sections": sections,
           "types_count": types_count, "func_count": funcs, "import_count": len(imports),
           "imports": imports, "export_count": len(exports), "exports": exports}
    log = ["[wasm] %s version=%d sections=%d" % (a.file, version, len(sections)),
           "  sections: " + ", ".join("%s(%d)" % (s["name"], s["size"]) for s in sections),
           "  types=%d funcs=%s imports=%d exports=%d" % (types_count, funcs if funcs is not None else "-", len(imports), len(exports))]
    for im in imports:
        log.append("  import %s.%s (%s)" % (im["module"], im["name"], im["kind"]))
    for ex in exports:
        log.append("  export %s (%s #%d)" % (ex["name"], ex["kind"], ex["index"]))
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())