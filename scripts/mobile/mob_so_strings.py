#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_so_strings.py — 原生库 .so 线索扫描：JNI 函数名（Java_*）/ 反 Hook·加固关键词 / URL·flag 特征（CTFkit · Mobile 原创 · 第 23 轮）

输入单个 .so 或 APK（自动遍历 lib/<abi>/*.so）：抽 ASCII 字符串（>=4 字节）后分类统计：
  - jni_functions：`Java_<包>_<类>_<方法>` 导出名（定位 native 实现入口）
  - hits 分类：anti_hook（frida / gum / xposed / magisk / substrate / riru / zygisk）、crypto（AES / RSA / SHA / MD5 / ECB / CBC / PKCS5Padding）、
               pack（libjiagu / libsecexe / libshellx / libexec.so / libmobisec / libbaiduprotect / DexProtector）、debug（ro.debuggable / test-keys）
  - flags（flag{…} 形态）、urls（http(s)://…）

用法示例：
    python scripts/mobile/mob_so_strings.py --file libnative.so
    python scripts/mobile/mob_so_strings.py --file app.apk --json
"""
import argparse
import json
import os
import re
import sys
import zipfile

STR_RE = re.compile(rb"[\x20-\x7e]{4,}")
JNI_RE = re.compile(r"Java_[A-Za-z0-9_]+")
FLAG_RE = re.compile(r"(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>]{4,200}")
CATS = {
    "anti_hook": re.compile(r"frida|gum-js|gmain|xposed|libsubstrate|magisk|zygisk|riru|re\.frida\.server", re.I),
    "crypto": re.compile(r"AES|DESede|RSA/|SHA-?256|MD5|AES/ECB|AES/CBC|PKCS5Padding|PKCS7Padding"),
    "pack": re.compile(r"libjiagu|libsecexe|libsecmain|libshellx|libexec\.so|libmobisec|libbaiduprotect|libprotectClass|DexProtector|libchaosvmp", re.I),
    "debug": re.compile(r"ro\.debuggable|ro\.secure|test-keys"),
}


def scan_blob(blob: bytes):
    strs = [m.group(0).decode("latin-1") for m in STR_RE.finditer(blob)]
    joined = "\n".join(strs)
    jni = sorted(set(JNI_RE.findall(joined)))
    hits, samples = {}, {}
    for cat, rx in CATS.items():
        found = sorted(set(m.group(0) for m in rx.finditer(joined)))
        if found:
            hits[cat] = len(found)
            samples[cat] = found[:12]
    flags = sorted(set(FLAG_RE.findall(joined + "\n" + blob.decode("latin-1", "ignore"))))
    urls = sorted(set(URL_RE.findall(joined)))
    return {"string_count": len(strs), "jni_functions": jni, "hits": hits, "samples": samples, "flags": flags, "urls": urls}


def main():
    ap = argparse.ArgumentParser(description="原生库 .so 线索扫描：JNI 函数名 / 反 Hook·加固关键词 / URL·flag（支持单 .so 或 APK 内全部 so）",
                                 epilog="示例: mob_so_strings.py --file app.apk --json")
    ap.add_argument("--file", required=True, help=".so 文件或 APK（zip）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    blobs = []
    try:
        if zipfile.is_zipfile(a.file):
            with zipfile.ZipFile(a.file) as z:
                for n in z.namelist():
                    if n.lower().endswith(".so"):
                        blobs.append((n, z.read(n)))
            if not blobs:
                return fail("APK 里没有 .so 原生库")
        else:
            with open(a.file, "rb") as f:
                blobs.append((os.path.basename(a.file), f.read()))
    except Exception as e:
        return fail("读取失败: %s" % e)
    per_file, all_jni, all_flags, all_urls = [], set(), set(), set()
    total_hits, total_samples = {}, {}
    total_strings = 0
    for name, blob in blobs:
        r = scan_blob(blob)
        per_file.append({"file": name, "size": len(blob), "string_count": r["string_count"],
                         "jni_count": len(r["jni_functions"]), "hits": r["hits"], "flags": r["flags"]})
        total_strings += r["string_count"]
        all_jni.update(r["jni_functions"]); all_flags.update(r["flags"]); all_urls.update(r["urls"])
        for k, v in r["hits"].items():
            total_hits[k] = total_hits.get(k, 0) + v
            total_samples.setdefault(k, [])
            for s in r["samples"][k]:
                if s not in total_samples[k] and len(total_samples[k]) < 12:
                    total_samples[k].append(s)
    log = ["[.so 字符串扫描] %d 个原生库，字符串 %d 条，JNI 函数 %d 个" % (len(blobs), total_strings, len(all_jni))]
    for f_ in per_file:
        log.append("  %s (%d 字节) strings=%d jni=%d" % (f_["file"], f_["size"], f_["string_count"], f_["jni_count"]))
    for k, v in sorted(total_hits.items()):
        log.append("  %-10s × %d: %s" % (k, v, ", ".join(total_samples.get(k, [])[:6])))
    if all_jni:
        log.append("  JNI: %s" % ", ".join(sorted(all_jni)[:10]) + (" …" if len(all_jni) > 10 else ""))
    if all_flags:
        log.append("  [!] flag: %s" % ", ".join(sorted(all_flags)))
    if all_urls:
        log.append("  URL: %s" % ", ".join(sorted(all_urls)[:8]))
    out = {"ok": True, "so_count": len(blobs), "string_count": total_strings, "jni_functions": sorted(all_jni),
           "hits": total_hits, "samples": total_samples, "flags": sorted(all_flags), "urls": sorted(all_urls), "per_file": per_file}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())