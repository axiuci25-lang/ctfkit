#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_apk_parts.py — APK 结构清单：dex / 原生库 abi / 资源 / assets 可疑物 / v1 签名文件（CTFkit · Mobile 原创 · 第 22 轮）

APK 就是个 zip：直接列 entry（名称/原始大小/压缩后/CRC），并按类型汇总：
  .dex 数量、lib/<abi>/*.so 原生库（含 abi 归类）、assets 里可疑文件（.dex/.so/.zip/.jar/.apk/.bin 或 > --big 字节）、
  META-INF 下的签名块（.RSA/.DSA/.EC）与清单 .MF、SO 里的架构。--grep 只看名字含关键词的条目。

用法示例：
    python scripts/mobile/mob_apk_parts.py --file app.apk
    python scripts/mobile/mob_apk_parts.py --file app.apk --grep flag --json
"""
import argparse
import json
import os
import sys
import zipfile

SUSPICIOUS_EXT = (".dex", ".so", ".zip", ".jar", ".apk", ".bin", ".sh", ".elf", ".py", ".js")


def main():
    ap = argparse.ArgumentParser(description="APK 结构清单：dex / 原生库 abi / assets 可疑文件 / 签名块",
                                 epilog="示例: mob_apk_parts.py --file app.apk --json")
    ap.add_argument("--file", required=True, help="APK（zip）文件")
    ap.add_argument("--big", type=int, default=1048576, help="assets 里超过此字节数也标可疑（默认 1 MiB）")
    ap.add_argument("--grep", default="", help="只看路径包含该关键词（不区分大小写）的条目")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    if not zipfile.is_zipfile(a.file):
        return fail("不是 zip/APK 文件")
    try:
        with zipfile.ZipFile(a.file) as z:
            infos = z.infolist()
    except Exception as e:
        return fail("读取失败: %s" % e)
    grep = a.grep.strip().lower()
    entries, dex, libs, assets, sigs = [], [], [], [], []
    total_raw = total_comp = 0
    for zi in infos:
        name = zi.filename
        if name.endswith("/"):
            continue
        raw = zi.file_size
        comp = zi.compress_size
        total_raw += raw
        total_comp += comp
        e = {"name": name, "size": raw, "compressed": comp, "crc": "%08x" % (zi.CRC & 0xFFFFFFFF)}
        entries.append(e)
        low = name.lower()
        if low.endswith(".dex") and not low.startswith("assets/"):
            dex.append(name)
        if low.startswith("lib/") and low.endswith(".so"):
            parts = name.split("/")
            libs.append({"path": name, "abi": parts[1] if len(parts) > 2 else "?"})
        if low.startswith("assets/"):
            base = low.rsplit("/", 1)[-1]
            if low.endswith(SUSPICIOUS_EXT) or raw > a.big:
                assets.append({"path": name, "size": raw, "reason": "可疑扩展名" if low.endswith(SUSPICIOUS_EXT) else "大文件"})
        if low.startswith("meta-inf/") and (low.endswith(".rsa") or low.endswith(".dsa") or low.endswith(".ec") or low.endswith(".mf") or low.endswith(".sf")):
            sigs.append(name)
    shown = [e for e in entries if not grep or grep in e["name"].lower()]
    log = ["[APK 结构] %d 个文件，解压后 %.1f KiB / 压缩后 %.1f KiB" % (len(entries), total_raw / 1024.0, total_comp / 1024.0)]
    log.append("  dex(%d): %s" % (len(dex), ", ".join(dex) or "-"))
    log.append("  原生库(%d): %s" % (len(libs), ", ".join("%s[%s]" % (l["path"].rsplit("/", 1)[-1], l["abi"]) for l in libs) or "-"))
    log.append("  签名块(%d): %s" % (len(sigs), ", ".join(sigs) or "-"))
    for s in assets:
        log.append("  [!] assets 可疑: %s (%d 字节，%s)" % (s["path"], s["size"], s["reason"]))
    if grep:
        log.append("  grep %r 命中 %d 条:" % (a.grep, len(shown)))
        for e in shown[:30]:
            log.append("    %-60s %8d" % (e["name"], e["size"]))
    if not dex and not libs:
        log.append("  （没有 dex 也没有 .so：可能不是典型 APK，或只是资源包/测试夹具）")
    payload = {"ok": True, "entry_count": len(entries), "total_raw": total_raw, "total_compressed": total_comp,
               "dex": dex, "native_libs": libs, "assets_suspicious": assets, "signature_files": sigs,
               "entries": shown[:200]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())