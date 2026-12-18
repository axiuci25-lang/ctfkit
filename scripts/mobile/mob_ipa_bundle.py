#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_ipa_bundle.py — iOS .ipa 包结构体检：主程序 Mach-O / Frameworks / PlugIns / dylib / embedded.mobileprovision（CTFkit · Mobile 原创 · 第 23 轮）

.ipa 是 zip：Payload/<App>.app/…。本工具统计：
  - App 名、主可执行文件（从 Info.plist 的 CFBundleExecutable 取，大小 + Mach-O 魔数：64 位小端 cffaedfe / 32 位 feedface / fat cafebabe）
  - Frameworks（*.framework 目录名）、PlugIns（*.appex）、dylibs（*.dylib）
  - embedded.mobileprovision：是否存在、是否含 "get-task-allow"（允许调试/附加）、是否含 ProvisionedDevices（开发/AdHoc 描述文件）、是否含 "ExpirationDate"
  - findings：get-task-allow 可调试、缺描述文件（App Store 重签名/越狱包常见）、fat 二进制、appex 扩展清单等。

用法示例：
    python scripts/mobile/mob_ipa_bundle.py --file app.ipa --json
"""
import argparse
import json
import os
import plistlib
import re
import sys
import zipfile


def main():
    ap = argparse.ArgumentParser(description="iOS .ipa 结构体检：主程序 Mach-O / Frameworks / PlugIns / dylib / mobileprovision",
                                 epilog="示例: mob_ipa_bundle.py --file app.ipa --json")
    ap.add_argument("--file", required=True, help=".ipa（zip）文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    if not zipfile.is_zipfile(a.file):
        return fail("不是 ipa/zip 文件")
    try:
        with zipfile.ZipFile(a.file) as z:
            names = [n for n in z.namelist() if not n.endswith("/")]
            app_dirs = sorted({m.group(1) for n in names for m in [re.match(r"^Payload/([^/]+\.app)/", n)] if m})
            if not app_dirs:
                return fail("ipa 里没有 Payload/*.app/")
            app = app_dirs[0]
            prefix = "Payload/%s/" % app
            app_files = [n for n in names if n.startswith(prefix)]
            plist_name = prefix + "Info.plist"
            exe_name = ""
            if plist_name in names:
                try:
                    pl = plistlib.loads(z.read(plist_name))
                    exe_name = pl.get("CFBundleExecutable", "") if isinstance(pl, dict) else ""
                except Exception:
                    exe_name = ""
            frameworks = sorted({n[len(prefix) + len("Frameworks/"):].split("/", 1)[0] for n in app_files if n.startswith(prefix + "Frameworks/")})
            plugins = sorted({n[len(prefix) + len("PlugIns/"):].split("/", 1)[0] for n in app_files if n.startswith(prefix + "PlugIns/")})
            dylibs = sorted({n.rsplit("/", 1)[-1] for n in app_files if n.lower().endswith(".dylib")})
            exe_info = None
            exe_path = prefix + exe_name if exe_name else ""
            if exe_path and exe_path in names:
                blob = z.read(exe_path)
                magic = blob[:4]
                macho = ("macho64" if magic == b"\xcf\xfa\xed\xfe" else "macho32" if magic == b"\xfe\xed\xfa\xce" else
                         "fat" if magic == b"\xca\xfe\xba\xbe" else "other")
                exe_info = {"name": exe_name, "size": len(blob), "macho": macho}
            mp_name = prefix + "embedded.mobileprovision"
            mp = {"found": mp_name in names}
            if mp["found"]:
                raw = z.read(mp_name)
                mp["get_task_allow"] = b"get-task-allow" in raw
                mp["has_devices"] = b"ProvisionedDevices" in raw
                mp["has_expiration"] = b"ExpirationDate" in raw
                mp["size"] = len(raw)
            total = sum(z.getinfo(n).file_size for n in names)
    except Exception as e:
        return fail("读取失败: %s" % e)
    findings = []
    if exe_info is None:
        findings.append("没找到主可执行文件（CFBundleExecutable=%r）" % exe_name)
    if not mp["found"]:
        findings.append("没有 embedded.mobileprovision：可能是 App Store 分发重打包/越狱包，或描述文件被剥离")
    else:
        if mp.get("get_task_allow"):
            findings.append("mobileprovision 含 get-task-allow：开发/调试签名，可用 lldb/Frida 附加调试")
        if mp.get("has_devices"):
            findings.append("mobileprovision 含 ProvisionedDevices：开发/AdHoc 分发描述文件")
    if exe_info and exe_info["macho"] == "fat":
        findings.append("主程序是 fat 二进制（多架构）")
    if plugins:
        findings.append("含 App Extension: %s（检查 NSExtension 共享容器/钥匙串访问组）" % ", ".join(plugins))
    out = {"ok": True, "app": app, "file_count": len(names), "total_uncompressed": total, "executable": exe_info,
           "frameworks": frameworks, "plugins": plugins, "dylibs": dylibs, "mobileprovision": mp, "findings": findings}
    log = ["[IPA 结构] %s：%d 个文件，解压后 %.1f KiB" % (app, len(names), total / 1024.0)]
    log.append("  主程序: %s" % ("%s (%d 字节, %s)" % (exe_info["name"], exe_info["size"], exe_info["macho"]) if exe_info else "(缺失)"))
    log.append("  Frameworks(%d): %s" % (len(frameworks), ", ".join(frameworks) or "-"))
    log.append("  PlugIns(%d): %s   dylibs(%d): %s" % (len(plugins), ", ".join(plugins) or "-", len(dylibs), ", ".join(dylibs) or "-"))
    if mp["found"]:
        log.append("  mobileprovision: get-task-allow=%s devices=%s 过期时间记录=%s" % (mp.get("get_task_allow"), mp.get("has_devices"), mp.get("has_expiration")))
    else:
        log.append("  mobileprovision: 缺失")
    for f_ in findings:
        log.append("  [注意] " + f_)
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())