#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""compiler_id.py — 编译器 / 打包器指纹识别（CTFkit 原创 · reverse 扩展）

对二进制（或任意文件）扫特征串，判断它由什么编译/打包：
  GCC / Clang / MSVC / MinGW / Go / Rust / PyInstaller / Nuitka / UPX / NSIS / Electron / .NET / Delphi / Nim
命中给出代号、匹配到的原文片段与后续建议（如 UPX→upx -d、PyInstaller→pyinstxtractor、.NET→dnSpy）。

用法示例：
    python scripts/reverse/18_extra/compiler_id.py --file chal.exe
"""
import argparse
import json
import re
import sys

# (代号, 正则(bytes), 建议)
RULES = [
    ("upx", rb"UPX!|UPX0|UPX1", "UPX 加壳：先 upx -d 脱壳再分析（内置 upx_helper / packer_id 可配合）"),
    ("pyinstaller", rb"PYZ-\d+|PyInstaller|pyi-runtime", "PyInstaller 打包的 Python：用 pyinstxtractor 解包，再对 .pyc 用 pyc_info"),
    ("nuitka", rb"Nuitka", "Nuitka 编译的 Python（C 扩展形态）"),
    ("go", rb"Go build ID:|go1\.\d+|runtime\.gopanic|\.gopclntab", "Go 语言编译：符号多，IDA/Ghidra 有 Go 插件可恢复函数名"),
    ("rust", rb"rustc|rust_begin_unwind|/rustc/|cargo", "Rust 编译：字符串里找 panic 信息与源文件名"),
    ("dotnet", rb"BSJB|mscoree\.dll|System\.Runtime", ".NET 程序集：dnSpy / ILSpy 直接反编译"),
    ("electron", rb"Electron/|electron\.asar|app\.asar", "Electron 应用：app.asar 解包看 JS 源码"),
    ("nsis", rb"Nullsoft\.Installer|Nullsoft\.NSIS|NSIS Error", "NSIS 安装包：7-Zip 可解包"),
    ("msvc", rb"Microsoft Visual C\+\+|MSVC|RichTM|RSDS", "MSVC 编译：可用 x64dbg/IDA 加载 pdb 签名"),
    ("mingw", rb"mingw|MinGW|GCC: \(x86_64-w64-", "MinGW GCC 编译的 Windows 程序"),
    ("clang", rb"clang version \d+|clang\+\+|libclang", "Clang/LLVM 编译"),
    ("gcc", rb"GCC: \([^)]+\) [\d.]+", "GNU GCC 编译"),
    ("delphi", rb"Borland|Embarcadero|Delphi", "Delphi/Borland 编译"),
    ("nim", rb"NimMain|nimFrame|Nim", "Nim 编译"),
]


def main():
    ap = argparse.ArgumentParser(description="编译器/打包器指纹识别（GCC/Clang/MSVC/Go/Rust/PyInstaller/UPX/NSIS/Electron/.NET…）",
                                 epilog="示例: compiler_id.py --file chal.exe")
    ap.add_argument("--file", required=True, help="要识别的文件")
    ap.add_argument("--max-mb", type=float, default=64, help="最多读前多少 MB（默认 64）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        with open(a.file, "rb") as f:
            data = f.read(int(a.max_mb * 1024 * 1024))
    except OSError as e:
        print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件")
        return 2
    hits = []
    for name, rx, hint in RULES:
        m = re.search(rx, data)
        if m:
            off = m.start()
            frag = data[max(0, off - 8):off + 48]
            text = "".join(chr(c) if 32 <= c < 127 else "." for c in frag)
            hits.append({"id": name, "offset": off, "sample": text, "hint": hint})
    hits.sort(key=lambda h: h["offset"])
    out = {"ok": True, "file": a.file, "size_read": len(data), "hits": hits,
           "primary": hits[0]["id"] if hits else None}
    log = ["[指纹] %s 命中 %d 项" % (a.file, len(hits))]
    for h in hits:
        log.append("  %-12s @0x%X  %s" % (h["id"], h["offset"], h["hint"]))
        log.append("               %s" % h["sample"])
    if not hits:
        log.append("  没命中常见编译/打包指纹")
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())