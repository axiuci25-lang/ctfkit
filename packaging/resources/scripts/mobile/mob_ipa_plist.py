#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_ipa_plist.py — iOS Info.plist 解析：Bundle ID / ATS 明文开关 / URL Scheme / 权限用途描述（CTFkit · Mobile 原创 · 第 22 轮）

输入 .ipa（zip 里找 Payload/*.app/Info.plist）或直接给 Info.plist（XML 或 binary bplist00 都行，用标准库 plistlib）：
输出 CFBundleIdentifier / 版本 / 最低系统 / 可执行名 / NSAppTransportSecurity（allowArbitraryLoads 明文开关）/ CFBundleURLTypes 的 scheme /
各 NS*UsageDescription 权限说明；并给 findings（ATS 全开、自定义 scheme、含 flag 的键值）。

用法示例：
    python scripts/mobile/mob_ipa_plist.py --file app.ipa
    python scripts/mobile/mob_ipa_plist.py --file Info.plist --json
"""
import argparse
import json
import os
import plistlib
import re
import sys
import zipfile

FLAG_RE = re.compile(r"(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)


def load_plist_bytes(data: bytes):
    return plistlib.loads(data)


def main():
    ap = argparse.ArgumentParser(description="iOS Info.plist 解析：Bundle ID / ATS / URL Scheme / 权限用途描述",
                                 epilog="示例: mob_ipa_plist.py --file app.ipa --json")
    ap.add_argument("--file", required=True, help=".ipa（zip）或 Info.plist（XML / binary）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    source = "file"
    try:
        if zipfile.is_zipfile(a.file):
            with zipfile.ZipFile(a.file) as z:
                cands = [n for n in z.namelist() if re.match(r"^Payload/[^/]+\.app/Info\.plist$", n)]
                if not cands:
                    return fail("ipa 里没有 Payload/*.app/Info.plist")
                data = z.read(cands[0])
                source = cands[0]
        else:
            with open(a.file, "rb") as f:
                data = f.read()
        pl = load_plist_bytes(data)
    except Exception as e:
        return fail("plist 解析失败: %s" % e)
    if not isinstance(pl, dict):
        return fail("plist 顶层不是字典")
    ats = pl.get("NSAppTransportSecurity") or {}
    allow_arb = bool(ats.get("NSAllowsArbitraryLoads", False)) if isinstance(ats, dict) else False
    schemes = []
    for t in pl.get("CFBundleURLTypes") or []:
        if isinstance(t, dict):
            schemes += [s for s in (t.get("CFBundleURLSchemes") or []) if isinstance(s, str)]
    usage = {k: v for k, v in pl.items() if k.startswith("NS") and k.endswith("UsageDescription") and isinstance(v, str)}
    flat = json.dumps(pl, ensure_ascii=False, default=str)
    flags = sorted(set(FLAG_RE.findall(flat)))
    findings = []
    if allow_arb:
        findings.append("NSAllowsArbitraryLoads=true：ATS 全关，允许任意 HTTP 明文请求（抓包/劫持重点）")
    if schemes:
        findings.append("自定义 URL Scheme: %s（可用 scheme:// 直接调起 App 深链，检查 handleOpenURL）" % ", ".join(schemes))
    if pl.get("UIFileSharingEnabled") or pl.get("UISupportsDocumentBrowser"):
        findings.append("开启了文件共享/文档浏览（Documents 目录可被外部访问）")
    if flags:
        findings.append("plist 里出现 flag 特征: %s" % ", ".join(flags))
    out = {"ok": True, "source": source, "bundle_id": pl.get("CFBundleIdentifier", ""), "bundle_name": pl.get("CFBundleName", ""),
           "display_name": pl.get("CFBundleDisplayName", ""), "short_version": pl.get("CFBundleShortVersionString", ""),
           "build": pl.get("CFBundleVersion", ""), "executable": pl.get("CFBundleExecutable", ""),
           "min_os": pl.get("MinimumOSVersion", ""), "ats_allow_arbitrary_loads": allow_arb,
           "url_schemes": schemes, "usage_descriptions": usage, "flags_hint": flags, "findings": findings,
           "keys": sorted(pl.keys())}
    log = ["[Info.plist] 来源=%s bundle=%s (%s) 版本=%s(%s) 最低系统=%s" % (source, out["bundle_id"] or "?", out["bundle_name"] or "-", out["short_version"], out["build"], out["min_os"] or "-")]
    log.append("  executable=%s  ATS 任意明文=%s" % (out["executable"] or "-", "是 ⚠" if allow_arb else "否"))
    if schemes:
        log.append("  URL Scheme: %s" % ", ".join(schemes))
    for k, v in usage.items():
        log.append("  %s = %s" % (k, v[:120]))
    for f_ in findings:
        log.append("  [风险] " + f_)
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())