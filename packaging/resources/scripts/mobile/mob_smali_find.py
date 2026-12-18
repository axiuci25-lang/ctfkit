#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_smali_find.py — 扫描 smali 源码里的敏感 API 调用 / 硬编码 URL·flag·密钥（CTFkit · Mobile 原创 · 第 22 轮）

拿到反编译后的 smali（单文件或目录递归 .smali）：按行匹配常见敏感调用与字符串常量：
  - 设备信息：getDeviceId / getSubscriberId / getSimSerialNumber / getLine1Number / getMacAddress
  - WebView 风险：addJavascriptInterface / setJavaScriptEnabled / setAllowUniversalAccessFromFileURLs / setWebContentsDebuggingEnabled
  - 动态加载 / 执行：DexClassLoader / PathClassLoader / Runtime;->exec / ProcessBuilder / System;->loadLibrary
  - 网络与校验：checkServerTrusted / setHostnameVerifier / TrustManager / Cipher / MessageDigest / doFinal
  - 存储与日志：getExternalStorageDirectory / Log;->d / Log;->e
以及 flag 形态 / http(s) URL / 32+ 位 hex（像密钥）常量。每条命中给 文件:行号 + 该行片段。

用法示例：
    python scripts/mobile/mob_smali_find.py --dir smali
    python scripts/mobile/mob_smali_find.py --file LoginActivity.smali --json
"""
import argparse
import json
import os
import re
import sys

API_PATTERNS = [
    ("device_id", r"getDeviceId|getSubscriberId|getSimSerialNumber|getLine1Number|getMacAddress"),
    ("webview_risk", r"addJavascriptInterface|setAllowUniversalAccessFromFileURLs|setWebContentsDebuggingEnabled"),
    ("js_enabled", r"setJavaScriptEnabled"),
    ("dynamic_load", r"DexClassLoader|PathClassLoader|InMemoryDexClassLoader|->loadLibrary"),
    ("exec", r"Runtime;->exec|ProcessBuilder|->exec\("),
    ("ssl_pinning", r"checkServerTrusted|setHostnameVerifier|CertificatePinner|X509TrustManager"),
    ("crypto", r"javax/crypto/Cipher|MessageDigest|->doFinal|SecretKeySpec|IvParameterSpec"),
    ("storage", r"getExternalStorageDirectory|getSharedPreferences|SQLiteDatabase|openOrCreateDatabase"),
    ("log", r"Landroid/util/Log;->[dveiw]\("),
]
API_RES = [(k, re.compile(rx)) for k, rx in API_PATTERNS]
FLAG_RE = re.compile(r"(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>]{4,200}")
HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,128}(?![0-9a-fA-F])")


def scan_text(text: str):
    hits, flags, urls, hexes = [], set(), set(), set()
    for i, line in enumerate(text.splitlines(), 1):
        for kind, rx in API_RES:
            if rx.search(line):
                hits.append({"kind": kind, "line": i, "text": line.strip()[:200]})
        flags.update(FLAG_RE.findall(line))
        urls.update(URL_RE.findall(line))
        for h in HEX_RE.findall(line):
            hexes.add(h)
    return hits, sorted(flags), sorted(urls), sorted(hexes)


def collect_files(a):
    if a.file:
        return [a.file]
    out = []
    for dp, _dns, fns in os.walk(a.dir):
        for fn in sorted(fns):
            if fn.lower().endswith((".smali", ".java", ".kt", ".xml", ".txt")):
                out.append(os.path.join(dp, fn))
    return out


def main():
    ap = argparse.ArgumentParser(description="扫描 smali（或反编译源码）里的敏感 API 调用与硬编码 flag/URL/密钥",
                                 epilog="示例: mob_smali_find.py --dir smali --json")
    ap.add_argument("--file", default="", help="单个 smali/java 文件")
    ap.add_argument("--dir", default="", help="目录（递归扫 .smali/.java/.kt/.xml/.txt）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not a.file and not a.dir:
        return fail("需要 --file 或 --dir", 2)
    if a.file and not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    if a.dir and not os.path.isdir(a.dir):
        return fail("目录不存在: %s" % a.dir, 2)
    files = collect_files(a)
    if not files:
        return fail("没找到可扫描的文件（.smali/.java/.kt/.xml/.txt）")
    all_hits, all_flags, all_urls, all_hex, per_file = [], set(), set(), set(), []
    for fp in files:
        with open(fp, "rb") as f:
            text = f.read().decode("utf-8", "replace")
        hits, flags, urls, hexes = scan_text(text)
        for h in hits:
            h["file"] = fp
            all_hits.append(h)
        all_flags.update(flags); all_urls.update(urls); all_hex.update(hexes)
        per_file.append({"file": fp, "hits": len(hits)})
    counts = {}
    for h in all_hits:
        counts[h["kind"]] = counts.get(h["kind"], 0) + 1
    log = ["[smali 扫描] %d 个文件，命中 %d 处敏感调用" % (len(files), len(all_hits))]
    for k, v in sorted(counts.items(), key=lambda x: -x[1]):
        log.append("  %-14s × %d" % (k, v))
    for h in all_hits[:40]:
        log.append("  [%s] %s:%d  %s" % (h["kind"], os.path.basename(h["file"]), h["line"], h["text"][:110]))
    if all_flags:
        log.append("  [!] flag: %s" % ", ".join(sorted(all_flags)))
    if all_urls:
        log.append("  URL: %s" % ", ".join(sorted(all_urls)[:10]))
    if all_hex:
        log.append("  hex 常量(%d): %s" % (len(all_hex), ", ".join(sorted(all_hex)[:5])[:160]))
    payload = {"ok": True, "files": len(files), "hit_count": len(all_hits), "counts": counts, "hits": all_hits[:300],
               "flags": sorted(all_flags), "urls": sorted(all_urls), "hex_constants": sorted(all_hex)[:50], "per_file": per_file[:100]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())