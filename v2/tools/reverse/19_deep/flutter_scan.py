#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""flutter_scan.py — Flutter 产物识别（APK / libflutter.so / libapp.so / 桌面嵌入）（beta3）。

静态识别：
  * APK/ZIP：lib/<abi>/libflutter.so、libapp.so、assets/flutter_assets/**（含 version/kernel_blob.bin）
  * 原始 ELF/PE/Mach-O：Dart VM/AOT 符号（_kDartIsolateSnapshotData 等）、Flutter 引擎版本串
  * 对全部输入扫描 flag 候选与 Dart/Flutter 线索
不依赖 blutter；给出下一步建议（libapp.so 用 Ghidra / 快照逆向工具，APK 先 rev_apk_info）。
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from revdeep_common import emit, error_out, find_flags, printable_runs, read_file, uniq_keep  # noqa: E402

VER_RE = re.compile(rb"(?:Flutter|flutter|Dart VM|engine)[^\r\n\x00]{0,80}?(\d+\.\d+\.\d+(?:\.\d+)?)")
VER_RE2 = re.compile(rb"Flutter (\d+\.\d+\.\d+(?:\.\d+)?)(?: \(([^)]+)\))?")


def _zip_scan(raw, max_entries=1200):
    out = {"zip": True, "engine_versions": [], "libflutter": [], "libapp": [], "flutter_assets": [], "assets_sample": [], "evidence": [], "flags": []}
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except Exception as e:  # noqa: BLE001
        out["error"] = str(e)
        return out
    names = zf.namelist()
    out["entry_count"] = len(names)
    for n in names[:max_entries]:
        low = n.lower()
        info = zf.getinfo(n)
        if low.endswith("libflutter.so") or low.endswith("flutter_windows.dll") or low.endswith("libflutter_linux_gtk.so"):
            out["libflutter"].append({"name": n, "size": info.file_size})
        if low.endswith("libapp.so") or low.endswith("app.so") or low.endswith("libapp.so"):
            out["libapp"].append({"name": n, "size": info.file_size})
        if "flutter_assets/" in low or low.endswith("flutter_assets"):
            out["flutter_assets"].append({"name": n, "size": info.file_size})
        if low.startswith("assets/") and len(out["assets_sample"]) < 30:
            out["assets_sample"].append(n)
        if low.endswith(("version", "kernel_blob.bin", "isolate_snapshot_data", "vm_snapshot_data")) and ("flutter" in low or "vm_snapshot" in low or "isolate_snapshot" in low):
            if info.file_size <= 4 * 1024 * 1024:
                try:
                    data = zf.read(n)
                except Exception:
                    data = b""
                if low.endswith("version"):
                    txt = data.decode("utf-8", "replace").strip().splitlines()
                    if txt and txt[0].strip():
                        out["engine_versions"].append("%s:%s" % (n, txt[0].strip()[:80]))
                out["flags"].extend(find_flags(data))
                if low.endswith("kernel_blob.bin"):
                    out["evidence"].append("debug kernel_blob.bin（含 Dart kernel 字节码，可用 strings/逆向工具分析）")
        # 读取 libflutter 的版本特征（限 16MB）
        if low.endswith(("libflutter.so", "flutter_windows.dll")) and info.file_size <= 16 * 1024 * 1024:
            try:
                data = zf.read(n)
            except Exception:
                data = b""
            for m in VER_RE2.finditer(data):
                out["engine_versions"].append(m.group(0).decode("ascii", "replace")[:120])
            for m in VER_RE.finditer(data):
                out["engine_versions"].append(m.group(0).decode("ascii", "replace")[:120])
            out["flags"].extend(find_flags(data))
        # 小文件辅助扫描 flag（flags 常藏在 assets）
        if low.startswith(("assets/", "res/")) and info.file_size <= 256 * 1024 and not low.endswith((".so", ".dll", ".png", ".jpg", ".ttf", ".otf")):
            try:
                out["flags"].extend(find_flags(zf.read(n)))
            except Exception:
                pass
    out["engine_versions"] = uniq_keep(out["engine_versions"])
    out["flags"] = uniq_keep(out["flags"])
    if out["libflutter"] or out["libapp"] or out["flutter_assets"]:
        if out["libapp"] or out["flutter_assets"]:
            out["evidence"].append("libapp.so / flutter_assets：Flutter AOT 应用（Dart AOT 快照）")
        if out["libflutter"]:
            out["evidence"].append("libflutter.so：Flutter 引擎库")
        if out["libapp"] and not out["libflutter"]:
            out["evidence"].append("仅见 libapp.so：可能是拆分 APK 或 AOT 产物")
    return out


def _raw_scan(raw):
    out = {"zip": False, "engine_versions": [], "evidence": [], "flags": uniq_keep(find_flags(raw))}
    markers = [
        (b"_kDartIsolateSnapshotData", "Dart AOT 快照符号 _kDartIsolateSnapshotData"),
        (b"_kDartVmSnapshotData", "Dart VM 快照符号 _kDartVmSnapshotData"),
        (b"_kDartIsolateSnapshotInstructions", "Dart AOT 指令段符号 _kDartIsolateSnapshotInstructions"),
        (b"dart::", "Dart VM C++ 符号 dart::"),
        (b"Dart_", "Dart 入口符号 Dart_"),
        (b"flutter_assets", "flutter_assets 资源路径"),
        (b"libflutter.so", "libflutter.so 引擎引用"),
        (b"FlutterEngine", "FlutterEngine 嵌入层引用"),
        (b"Flutter", "Flutter 可读串"),
    ]
    for needle, desc in markers:
        if needle in raw:
            out["evidence"].append(desc)
    for m in VER_RE2.finditer(raw):
        out["engine_versions"].append(m.group(0).decode("ascii", "replace")[:120])
    for m in VER_RE.finditer(raw):
        out["engine_versions"].append(m.group(0).decode("ascii", "replace")[:120])
    out["engine_versions"] = uniq_keep(out["engine_versions"])
    kind = "native"
    is_elf = raw[:4] == b"\x7fELF"
    is_macho = raw[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")
    if b"_kDartIsolateSnapshotData" in raw or b"_kDartIsolateSnapshotInstructions" in raw:
        kind = "libapp"
    elif b"libflutter.so" in raw or b"FlutterEngine" in raw or is_elf and b"flutter" in raw.lower():
        kind = "libflutter"
    elif is_macho or is_elf:
        if b"Dart_" in raw or b"dart::" in raw:
            kind = "native_with_dart"
    out["kind"] = kind
    out["is_elf"] = is_elf
    out["is_macho"] = is_macho
    return out


def main():
    ap = argparse.ArgumentParser(description="Flutter 产物静态识别（APK / libflutter / libapp / 桌面嵌入）")
    ap.add_argument("--file", required=True, help="APK / libflutter.so / libapp.so / 任意 Flutter 相关二进制")
    ap.add_argument("--max-mb", type=float, default=128, help="最多读取多少 MB（默认 128）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        raw = read_file(a.file, int(a.max_mb * 1024 * 1024))
    except OSError as e:
        return error_out("读不到文件：%s" % e, a.json)

    suffix = os.path.splitext(a.file)[1].lower()
    if raw[:2] == b"PK" or suffix in (".apk", ".zip", ".aab"):
        res = _zip_scan(raw)
        if res.get("error"):
            return error_out("APK/ZIP 解析失败：%s" % res["error"], a.json)
        flutter = bool(res["libflutter"] or res["libapp"] or res["flutter_assets"])
        kind = "apk_flutter" if flutter and (suffix == ".apk" or "androidmanifest.xml" in [n.lower() for n in []]) else ("zip_flutter" if flutter else "zip_not_flutter")
        if flutter:
            # APK 判定：查看是否有 AndroidManifest.xml（zipfile namelist）
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    names_low = {n.lower() for n in zf.namelist()}
                if "androidmanifest.xml" in names_low or any(n.endswith(".dex") for n in names_low):
                    kind = "apk_flutter"
            except Exception:
                pass
        obj = {
            "ok": True, "file": a.file, "flutter": flutter, "kind": kind,
            "evidence": res["evidence"], "engine_version": res["engine_versions"][:8],
            "entry_count": res.get("entry_count", 0),
            "libflutter": res["libflutter"], "libapp": res["libapp"],
            "flutter_assets_count": len(res["flutter_assets"]),
            "flutter_assets_sample": res["flutter_assets"][:20],
            "assets_sample": res["assets_sample"], "flags": res["flags"],
            "hint": "AOT 逻辑在 libapp.so（Dart 快照），可配合 blutter/Ghidra；APK 先 rev_apk_info 看整体结构",
        }
        log = ["[Flutter] %s → %s（flutter=%s）" % (a.file, kind, flutter)]
        for e in res["evidence"]:
            log.append("  证据: " + e)
        if res["engine_versions"]:
            log.append("  版本线索: " + "; ".join(res["engine_versions"][:5]))
        log.append("  libflutter=%d libapp=%d flutter_assets=%d" % (len(res["libflutter"]), len(res["libapp"]), len(res["flutter_assets"])))
        if res["flags"]:
            log.append("  FLAGS: " + ", ".join(res["flags"]))
        return emit(obj, a.json, log)

    res = _raw_scan(raw)
    flutter = bool(res["evidence"])
    obj = {
        "ok": True, "file": a.file, "flutter": flutter, "kind": res["kind"] if flutter else "not_flutter",
        "evidence": res["evidence"], "engine_version": res["engine_versions"][:8],
        "flags": res["flags"], "is_elf": res["is_elf"], "is_macho": res["is_macho"],
        "hint": "libflutter.so 是引擎，真正的 Dart 业务在 libapp.so；若只有 libflutter.so，请同时提供 libapp.so / APK",
    }
    log = ["[Flutter] %s → %s（flutter=%s）" % (a.file, obj["kind"], flutter)]
    for e in res["evidence"][:12]:
        log.append("  证据: " + e)
    if res["engine_versions"]:
        log.append("  版本线索: " + "; ".join(res["engine_versions"][:5]))
    if res["flags"]:
        log.append("  FLAGS: " + ", ".join(res["flags"]))
    return emit(obj, a.json, log)


if __name__ == "__main__":
    sys.exit(main())
