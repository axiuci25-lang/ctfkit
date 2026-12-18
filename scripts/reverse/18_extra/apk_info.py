#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""apk_info.py — APK 结构速览（CTFkit 原创 · reverse 扩展 · 第 12 轮）

把 .apk 当 zip 看：入口数、有没有 AndroidManifest.xml / resources.arsc、classes*.dex 个数、
原生库与 ABI 列表（lib/<abi>/*.so）、assets 文件、META-INF 签名文件（*.RSA/*.DSA/*.EC/*.SF）。
安卓逆向题第一步：先看有没有 so、几个 dex、签名是谁。

用法示例：
    python scripts/reverse/18_extra/apk_info.py --file app.apk
"""
import argparse
import json
import re
import sys
import zipfile

DEX_RE = re.compile(r"^classes\d*\.dex$")


def main():
    ap = argparse.ArgumentParser(description="APK 结构速览：dex 数量 / ABI 与 native so / assets / 签名文件 / Manifest 是否在",
                                 epilog="示例: apk_info.py --file app.apk")
    ap.add_argument("--file", required=True, help=".apk 文件路径（zip 格式）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        z = zipfile.ZipFile(a.file)
        names = z.namelist()
    except (OSError, zipfile.BadZipFile) as e:
        msg = "不是有效 APK/zip: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    dex = sorted(n for n in names if DEX_RE.match(n))
    libs = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
    abis = sorted({n.split("/")[1] for n in libs if len(n.split("/")) >= 3})
    assets = [n for n in names if n.startswith("assets/")][:50]
    signers = sorted(n for n in names if n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC", ".SF")))
    out = {"ok": True, "file": a.file, "entries": len(names),
           "has_manifest": "AndroidManifest.xml" in names, "has_resources": "resources.arsc" in names,
           "dex_count": len(dex), "dex_files": dex, "abis": abis, "native_libs": libs[:40],
           "native_lib_count": len(libs), "assets": assets, "signers": signers}
    log = ["[APK] %s  %d 个条目" % (a.file, len(names)),
           "  manifest=%s resources=%s dex=%d %s" % (out["has_manifest"], out["has_resources"], len(dex), ", ".join(dex)),
           "  ABI: %s   native so: %d 个" % (", ".join(abis) or "-", len(libs)),
           "  signers: " + (", ".join(signers) or "-")]
    if assets:
        log.append("  assets: " + ", ".join(assets[:10]))
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())