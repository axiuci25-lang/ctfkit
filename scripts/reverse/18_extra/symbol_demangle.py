#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""symbol_demangle.py — C++ Itanium / Rust legacy 符号反修饰（CTFkit 原创 · reverse 扩展 · 第 12 轮）

把 `_ZN4core3fmt5write17h0123456789abcdefE` 这种嵌套名字拆成可读的 `core::fmt::write`（顺带识别并去掉 Rust 的 h+16hex 哈希后缀）；
支持 macOS 的 `__ZN` 前缀与基础 `_Z3foo...` 单段形式；非可解析符号原样返回（kind=unchanged）。
不处理完整参数类型编码（只恢复函数/命名空间路径）。

用法示例：
    python scripts/reverse/18_extra/symbol_demangle.py --symbols "_ZN4core3fmt5write17h0123456789abcdefE,_ZN3foo3barEv"
"""
import argparse
import json
import re
import sys


def demangle(sym):
    s = sym.strip()
    if s.startswith("__Z"):
        s = s[1:]
    if s.startswith("_ZN"):
        i, parts = 3, []
        while i < len(s) and s[i].isdigit():
            j = i
            while j < len(s) and s[j].isdigit():
                j += 1
            n = int(s[i:j])
            if n <= 0 or j + n > len(s):
                break
            name = s[j:j + n]
            parts.append(name)
            i = j + n
            if i < len(s) and s[i] == "E":
                i += 1
                break
        if not parts:
            return None
        if re.fullmatch(r"h[0-9a-f]{16}", parts[-1]):
            parts = parts[:-1]
            kind = "rust-legacy"
        else:
            kind = "cpp-itanium"
        return "::".join(parts), kind
    m = re.match(r"_Z(\d+)", s)
    if m:
        n = int(m.group(1))
        name = s[m.end():m.end() + n]
        if len(name) == n:
            return name, "cpp-basic"
    return sym, "unchanged"


def main():
    ap = argparse.ArgumentParser(description="反修饰 C++ Itanium / Rust legacy 嵌套符号（_ZN…E → a::b::c，去 Rust 哈希后缀）",
                                 epilog="示例: symbol_demangle.py --symbols \"_ZN4core3fmt5write17h0123456789abcdefE\"")
    ap.add_argument("--symbols", default="", help="符号串（逗号/分号/换行分隔）")
    ap.add_argument("--file", default="", help="从文件读符号（每行一个）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    syms = [x.strip() for x in re.split(r"[,\n;；]", a.symbols) if x.strip()]
    if a.file:
        try:
            with open(a.file, encoding="utf-8", errors="replace") as f:
                syms += [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
        except OSError as e:
            print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件")
            return 2
    if not syms:
        msg = "给 --symbols 或 --file"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    rows = []
    for s in syms:
        d = demangle(s)
        if d is None:
            rows.append({"input": s, "output": s, "kind": "unchanged"})
        else:
            rows.append({"input": s, "output": d[0], "kind": d[1]})
    changed = sum(1 for r in rows if r["kind"] != "unchanged")
    out = {"ok": True, "total": len(rows), "demangled": changed, "rows": rows}
    log = ["[反修饰] %d 个符号，%d 个解出" % (len(rows), changed)]
    log += ["  %-12s %s -> %s" % (r["kind"], r["input"], r["output"]) for r in rows]
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())