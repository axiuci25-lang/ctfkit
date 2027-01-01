#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""deep_triage.py — Reverse 多载体深度分诊（beta3）。

对未知文件做静态载体识别并给出下一步工具链：
  ELF / PE / Mach-O / Wasm / DEX / Java class / PYC / Lua
  APK 及其框架子类（Flutter / Unity / React Native / Cordova / Godot / Xamarin）
  Flutter（libflutter/libapp/flutter_assets）、Godot PCK（含内嵌）
  Unity IL2CPP（global-metadata.dat / libil2cpp）
  .NET/CLR（BSJB / PE COM 目录）、PyInstaller（MEI cookie）
  Go / Rust / Electron / UPX 等语言/打包特征
输出 primary / carriers[] / recommended_tools[] / flags[]；不联网、不执行目标。
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import struct
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from revdeep_common import emit, error_out, find_flags, read_file, uniq_keep  # noqa: E402

PYC_MAGICS = {b"\x55\x0d\x0d\x0a", b"\x61\x0d\x0d\x0a", b"\x6f\x0d\x0d\x0a", b"\xa7\x0d\x0d\x0a",
              b"\xcb\x0d\x0d\x0a", b"\xf3\x0d\x0d\x0a", b"\x0d\x0d\x0d\x0a", b"\x0d\x0d\x0d\x0a"}


def _pe_info(raw):
    """粗解析 PE：返回 (is_pe, is_dotnet, is_dll, is_exe)。不依赖 pefile。"""
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        return False, False, False, False
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off:pe_off + 4] != b"PE\x00\x00":
        return True, False, False, False
    machine, nsections = struct.unpack_from("<HH", raw, pe_off + 4)
    opt_size = struct.unpack_from("<H", raw, pe_off + 20)[0]
    chars = struct.unpack_from("<H", raw, pe_off + 22)[0]
    opt_off = pe_off + 24
    is_dotnet = False
    if opt_size >= 2 and opt_off + opt_size <= len(raw):
        magic = struct.unpack_from("<H", raw, opt_off)[0]
        # PE32: DataDirectory 起始 opt+96；PE32+: opt+112；CLR Runtime Header 是第 14 项（index 14）
        dd_off = opt_off + (96 if magic == 0x10B else 112)
        clr_dir = dd_off + 14 * 8
        if clr_dir + 8 <= len(raw):
            rva, size = struct.unpack_from("<II", raw, clr_dir)
            if rva != 0 and size != 0:
                is_dotnet = True
    if b"BSJB" in raw or b"mscoree.dll" in raw or b"System.Runtime" in raw:
        is_dotnet = True
    return True, is_dotnet, bool(chars & 0x2000), bool(chars & 0x0002)


def _zip_frames(raw):
    """列出 ZIP/APK 条目（名字、大小）→ dict。"""
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except Exception:
        return None
    entries = []
    for info in zf.infolist():
        entries.append({"name": info.filename, "size": info.file_size})
    low = [e["name"].lower() for e in entries]
    names = set(low)
    flags = []
    # 扫描小文本/资源条目里的 flag（最多 100 个，单条 <= 256KB）
    for info in zf.infolist()[:300]:
        lname = info.filename.lower()
        if info.file_size <= 256 * 1024 and not lname.endswith((".so", ".dll", ".dylib", ".png", ".jpg", ".jpeg", ".webp", ".ttf", ".otf", ".woff", ".ico", ".jar", ".dex")):
            try:
                flags.extend(find_flags(zf.read(info.filename)))
            except Exception:
                pass
    return {"entries": entries, "names": names, "flags": uniq_keep(flags)}


def _detect(raw, path="", max_mb=64):
    """返回 (carriers, flags, meta_notes)。carriers 每项: id/family/label/confidence/evidence/recommended_tools。"""
    carriers = []
    flags = find_flags(raw)
    notes = []
    suffix = os.path.splitext(path)[1].lower()
    lowdata = raw[: min(len(raw), 8 * 1024 * 1024)]
    head16 = raw[:16]

    def add(cid, family, label, conf, evidence, tools):
        carriers.append({
            "id": cid, "family": family, "label": label, "confidence": round(float(conf), 2),
            "evidence": evidence, "recommended_tools": tools,
        })

    is_elf = head16.startswith(b"\x7fELF")
    is_pe, is_dotnet, is_dll, is_exe = _pe_info(raw) if head16[:2] == b"MZ" else (False, False, False, False)
    is_macho = head16[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")
    is_wasm = head16[:4] == b"\x00asm"
    is_zip = raw[:2] == b"PK"
    is_dex = head16[:4] == b"dex\n"
    is_java = head16[:4] == b"\xca\xfe\xba\xbe"
    is_lua = head16[:4] in (b"\x1bLua", b"\x1bLJ")
    is_godot = raw[:4] == b"GDPC"
    is_unity_meta = raw[:4] == b"\xaf\x1b\xb1\xfa"
    is_pyc = head16[:4] in PYC_MAGICS or (suffix in (".pyc", ".pyo") and len(raw) > 16 and raw[2:4] == b"\r\n")

    # --- 打包器/语言特征（跨载体）---
    has_cookie = b"MEI\014\013\012\013\016" in raw
    has_bsjb = b"BSJB" in raw
    has_go = (b"Go build ID:" in raw) or (re.search(rb"go1\.\d+", raw) is not None) or (b"runtime.gopanic" in raw) or (b".gopclntab" in raw)
    has_rust = (b"rust_begin_unwind" in raw) or (b"/rustc/" in raw) or (re.search(rb"rustc [0-9]+\.[0-9]+", raw) is not None)
    has_upx = (b"UPX!" in raw[:0x4000]) or (b"UPX0" in raw and b"UPX1" in raw)
    has_flutter = (b"libflutter.so" in raw) or (b"libapp.so" in raw) or (b"flutter_assets" in raw) or (b"FlutterEngine" in raw)
    has_unity = (b"global-metadata.dat" in raw) or (b"libil2cpp.so" in raw) or (b"UnityPlayer" in raw) or (b"il2cpp" in raw)
    has_godot = is_godot or (b"Godot Engine" in raw) or (b"godot" in lowdata.lower() and b".pck" in lowdata.lower())

    # --- ZIP / APK / 框架子载体 ---
    if is_zip:
        z = _zip_frames(raw)
        if z:
            flags.extend(z["flags"])
            flags = uniq_keep(flags)
            names = z["names"]
            entry_count = len(z["entries"])
            is_apk = ("androidmanifest.xml" in names) or any(n.endswith(".dex") for n in names)
            framework = []
            if any(n.endswith("libflutter.so") or n.endswith("libapp.so") for n in names) or any("flutter_assets/" in n for n in names):
                framework.append("flutter")
                add("flutter", "reverse", "Flutter 应用/产物", 0.95, ["APK/ZIP 内含 libflutter.so/libapp.so/flutter_assets"], ["rev_flutter_scan", "rev_apk_info", "rev_ghidra_headless", "secret_scan"])
            if any("libunity.so" in n or "libil2cpp.so" in n for n in names) or any("assets/bin/data" in n for n in names):
                framework.append("unity")
                add("unity", "reverse", "Unity IL2CPP 应用", 0.93, ["APK/ZIP 内含 libil2cpp/libunity 或 assets/bin/Data"], ["rev_unity_meta", "rev_apk_info", "rev_ghidra_headless"])
            if "assets/index.android.bundle" in names or any(n.endswith("index.android.bundle") for n in names):
                framework.append("react-native")
                add("react-native", "reverse", "React Native (Hermes/JS bundle)", 0.9, ["assets/index.android.bundle"], ["archive_probe", "secret_scan", "strings_scan"])
            if any(n.endswith("cordova.js") or n.endswith("capacitor.config.json") for n in names) or "assets/www/index.html" in names:
                framework.append("cordova")
                add("cordova", "reverse", "Cordova/Capacitor WebView 应用", 0.75, ["assets/www 或 cordova.js"], ["archive_probe", "secret_scan"])
            if any(n.endswith(".pck") for n in names) and is_apk:
                framework.append("godot")
                add("godot", "reverse", "Godot 引擎资源包", 0.9, ["APK/ZIP 内含 .pck"], ["rev_godot_pck", "archive_probe"])
            if any(n.endswith("libmonodroid.so") or n.endswith("libmonosgen-2.0.so") for n in names) or any(n.startswith("assemblies/") or "/assemblies/" in n for n in names):
                framework.append("xamarin")
                add("xamarin", "reverse", "Xamarin/.NET Android 应用", 0.82, ["assemblies/ 或 libmonodroid.so"], ["rev_dotnet_meta", "rev_apk_info"])
            if any(n.endswith(".pck") for n in names) and not is_apk:
                framework.append("godot")
                add("godot", "reverse", "Godot PCK（ZIP 封装）", 0.85, ["ZIP 内含 .pck"], ["rev_godot_pck", "archive_probe"])
            if has_cookie or any(n.endswith(".pyc") for n in names) and any("pyi" in n for n in names):
                add("pyinstaller", "reverse", "PyInstaller 打包（ZIP 内含 pyc/运行时）", 0.7, ["ZIP 内 pyc 或 PyInstaller cookie"], ["rev_pyinstaller", "rev_pyc_info"])
            if is_apk:
                ev = ["AndroidManifest.xml 或 classes*.dex"] + (["框架：" + ", ".join(framework)] if framework else [])
                add("android-apk", "reverse", "Android APK", 0.9, ev, ["rev_apk_info", "archive_probe"] + ([] if "flutter" in framework else ["rev_apk_info"]))
            else:
                if not any(c["id"] in ("godot", "pyinstaller") for c in carriers):
                    add("zip", "reverse", "ZIP/归档容器", 0.72, ["PK 头，%d 个条目" % entry_count], ["archive_probe", "secret_scan"])
            if not is_apk:
                # ZIP 内还可能包含 .pck / 资源
                pass

    # --- 原生载体 ---
    if is_elf:
        ev = ["ELF 魔数 0x7F454C46"]
        tools = ["elf_parse", "rev_compiler_id", "rev_ghidra_headless"]
        if has_go:
            ev.append("Go buildinfo/gopclntab 特征")
            tools.insert(0, "strings_scan")
        if has_rust:
            ev.append("Rust rustc/panic 特征")
        if has_flutter:
            ev.append("Flutter 引擎/快照串（libflutter/libapp）")
            add("flutter", "reverse", "Flutter 原生库（ELF）", 0.88, ev, ["rev_flutter_scan", "rev_ghidra_headless", "strings_scan"])
        if has_unity:
            add("unity", "reverse", "Unity 原生库/元数据引用（ELF）", 0.8, ["il2cpp/UnityPlayer 特征"], ["rev_unity_meta", "rev_ghidra_headless"])
        if has_godot:
            add("godot", "reverse", "Godot 引擎二进制/内嵌 PCK（ELF）", 0.8, ["Godot 特征"], ["rev_godot_pck", "rev_ghidra_headless"])
        add("elf", "reverse", "ELF 可执行/共享库", 0.9, ev, tools)
    elif is_pe:
        label = "PE DLL" if is_dll else ("PE 可执行文件" if is_exe else "PE 文件")
        ev = ["MZ + PE 头"]
        tools = ["pe_parse", "packer_id", "rev_compiler_id", "rev_ghidra_headless"]
        if is_dotnet or has_bsjb:
            ev.append("CLR Runtime Header / BSJB 元数据")
            add("dotnet", "reverse", ".NET/CLR 程序集", 0.93, ev, ["rev_dotnet_meta", "secret_scan", "strings_scan"])
        if has_cookie or b"pyi-runtime" in raw or b"PYZ-" in raw:
            add("pyinstaller", "reverse", "PyInstaller 打包程序（PE）", 0.93, ["MEI cookie / pyi-runtime"], ["rev_pyinstaller", "rev_pyc_info", "strings_scan"])
        if has_godot:
            add("godot", "reverse", "Godot 导出程序（PE/内嵌 PCK）", 0.86, ["Godot/内嵌 GDPC 特征"], ["rev_godot_pck", "rev_ghidra_headless"])
        if has_unity:
            add("unity", "reverse", "Unity 导出程序（PE/UnityPlayer）", 0.82, ["UnityPlayer/il2cpp 特征"], ["rev_unity_meta", "rev_ghidra_headless"])
        if has_flutter:
            add("flutter", "reverse", "Flutter 桌面程序（PE）", 0.82, ["flutter_windows.dll/flutter_assets"], ["rev_flutter_scan", "rev_ghidra_headless"])
        if has_go:
            ev.append("Go 语言特征")
        if has_rust:
            ev.append("Rust 语言特征")
        add("pe", "reverse", label, 0.88, ev, tools)
    elif is_macho:
        ev = ["Mach-O 魔数"]
        tools = ["rev_macho_info", "rev_ghidra_headless", "strings_scan"]
        if has_go:
            ev.append("Go 语言特征")
        if has_rust:
            ev.append("Rust 语言特征")
        add("macho", "reverse", "Mach-O（macOS/iOS）", 0.88, ev, tools)
    elif is_wasm:
        # 解析 wasm 版本与常见 section 计数（只报事实，不反编译）
        ev = ["Wasm 魔数 \\0asm"]
        version = struct.unpack_from("<I", raw, 4)[0] if len(raw) >= 8 else 0
        ev.append("Wasm 版本 %d" % version)
        add("wasm", "reverse", "WebAssembly 模块", 0.93, ev, ["rev_wasm_info", "strings_scan", "entropy_map"])
    elif is_unity_meta:
        add("unity-metadata", "reverse", "Unity IL2CPP global-metadata.dat", 0.96, ["sanity 0xFAB11BAF"], ["rev_unity_meta", "strings_scan"])
    elif is_godot:
        add("godot-pck", "reverse", "Godot PCK 资源包", 0.97, ["GDPC 魔数"], ["rev_godot_pck", "strings_scan"])
    elif is_dex:
        add("dex", "reverse", "Dalvik DEX 字节码", 0.93, ["dex\\n 魔数"], ["rev_dex_info", "strings_scan"])
    elif is_java:
        add("java-class", "reverse", "Java class 字节码", 0.9, ["CAFEBABE 魔数"], ["rev_java_class", "strings_scan"])
    elif is_lua:
        add("lua", "reverse", "Lua / LuaJIT 字节码", 0.88, ["Lua 字节码头"], ["strings_scan", "entropy_map"])
    elif is_pyc:
        add("pyc", "reverse", "Python 字节码 PYC", 0.92, ["PYC 魔数/扩展名"], ["rev_pyc_info", "strings_scan"])

    # --- 无强魔数但语言/打包器特征可见时补充分支 ---
    if has_cookie and not any(c["id"] == "pyinstaller" for c in carriers):
        add("pyinstaller", "reverse", "PyInstaller 打包（MEI cookie）", 0.9, ["MEI cookie"], ["rev_pyinstaller", "rev_pyc_info"])
    if is_dotnet and not any(c["id"] == "dotnet" for c in carriers):
        add("dotnet", "reverse", ".NET/CLR 程序集", 0.85, ["BSJB/CLR 目录"], ["rev_dotnet_meta", "strings_scan"])
    if has_flutter and not any(c["id"] == "flutter" for c in carriers):
        add("flutter", "reverse", "Flutter 产物", 0.8, ["libflutter/libapp/flutter_assets"], ["rev_flutter_scan", "rev_ghidra_headless"])
    if has_unity and not any(c["id"] == "unity" for c in carriers):
        add("unity", "reverse", "Unity IL2CPP 产物", 0.75, ["global-metadata/libil2cpp/UnityPlayer"], ["rev_unity_meta", "rev_ghidra_headless"])
    if has_godot and not any(c["id"] in ("godot", "godot-pck") for c in carriers):
        add("godot", "reverse", "Godot 游戏/资源", 0.78, ["Godot/PCK 特征"], ["rev_godot_pck", "rev_ghidra_headless"])

    # 通用语言/加壳补充（不覆盖主载体，只给证据）
    if has_go:
        notes.append("语言特征：Go（buildinfo/gopclntab），Ghidra 可恢复函数符号")
    if has_rust:
        notes.append("语言特征：Rust（panic/rustc 路径），字符串中常有源文件名线索")
    if has_upx:
        notes.append("检测到 UPX 壳特征：先 upx_helper / upx -d 脱壳再分析")

    # 桌面 .asar / Electron 简单特征
    if b"Electron" in raw and (suffix == ".asar" or b"app.asar" in raw or b"electron.asar" in raw):
        add("electron", "reverse", "Electron ASAR/应用", 0.82, ["Electron/app.asar 特征"], ["strings_scan", "archive_probe"])
    # 纯文本 / 未知
    if not carriers:
        text_ratio = (sum(32 <= b < 127 or b in (9, 10, 13) for b in raw[:4096]) / max(1, min(len(raw), 4096)))
        if text_ratio > 0.9:
            add("text", "reverse", "文本/脚本", 0.6, ["高可打印文本占比"], ["strings_scan", "secret_scan"])
        else:
            add("unknown", "reverse", "未知/自定义载体", 0.35, ["未命中常见魔数"], ["entropy_map", "strings_scan", "secret_scan"])

    carriers.sort(key=lambda c: (-c["confidence"], c["id"]))
    return carriers, flags, notes


def main():
    ap = argparse.ArgumentParser(description="Reverse 多载体深度分诊（ELF/PE/Mach-O/Wasm/APK/Flutter/Godot/Unity/.NET/PyInstaller…）")
    ap.add_argument("--file", required=True, help="目标文件")
    ap.add_argument("--max-mb", type=float, default=64, help="最多读取多少 MB（默认 64）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        raw = read_file(a.file, int(a.max_mb * 1024 * 1024))
    except OSError as e:
        return error_out("读不到文件：%s" % e, a.json)

    carriers, flags, notes = _detect(raw, a.file)
    primary = carriers[0] if carriers else {"id": "unknown", "family": "reverse", "label": "未知/自定义载体", "confidence": 0.35, "evidence": [], "recommended_tools": ["entropy_map", "strings_scan"]}
    tools = []
    for c in carriers:
        for t in c.get("recommended_tools", []):
            if t not in tools:
                tools.append(t)
    if primary["id"] in ("elf", "pe", "macho") and "rev_ghidra_headless" not in tools:
        tools.append("rev_ghidra_headless")
    obj = {
        "ok": True,
        "file": a.file,
        "size": len(raw),
        "primary": primary,
        "family": primary["id"],
        "carriers": carriers,
        "recommended_tools": tools,
        "flags": flags,
        "notes": notes,
        "hint": "深分诊只给载体与工具路线；请按 recommended_tools 继续（APK 先 rev_apk_info，Godot 用 rev_godot_pck，.NET 用 rev_dotnet_meta，Unity 用 rev_unity_meta，Flutter 用 rev_flutter_scan，PyInstaller 用 rev_pyinstaller，原生二进制用 rev_ghidra_headless）",
    }
    log = ["[DeepTriage] %s → 主载体：%s（%s，置信度 %.2f）" % (a.file, primary["label"], primary["id"], primary["confidence"])]
    for c in carriers:
        log.append("  - %-18s %-34s conf=%.2f  证据=%s" % (c["id"], c["label"], c["confidence"], "; ".join(c["evidence"])))
    log.append("  建议工具链：" + " → ".join(tools))
    for n in notes:
        log.append("  线索：" + n)
    if flags:
        log.append("  FLAGS: " + ", ".join(flags))
    return emit(obj, a.json, log)


if __name__ == "__main__":
    sys.exit(main())
