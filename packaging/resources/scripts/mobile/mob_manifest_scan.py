#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_manifest_scan.py — AndroidManifest 扫描：包名 / 权限 / 导出组件 / debuggable·allowBackup·cleartext 风险（CTFkit · Mobile 原创 · 第 22 轮）

输入 APK（zip 里取 AndroidManifest.xml）或 AndroidManifest.xml 文件：
  - 明文 XML：ElementTree 解析（自动忽略 android 命名空间）
  - 二进制 AXML（0x03 0x00 0x08 0x00 开头）：启发式从字节里抠 UTF-8/UTF-16 字符串 → 猜包名 / android.permission.* / flag 特征
输出：package、permissions、exported 组件（activity/service/receiver/provider）、flags（debuggable / allowBackup / usesCleartextTraffic）、
main activity、findings（风险提示：debuggable=true、allowBackup=true、cleartext=true、无权限保护的导出组件…）。

用法示例：
    python scripts/mobile/mob_manifest_scan.py --file app.apk
    python scripts/mobile/mob_manifest_scan.py --file AndroidManifest.xml --json
"""
import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
PERM_RE = re.compile(r"android\.permission\.[A-Z0-9_]+")
PKG_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+){2,}$")
FLAG_RE = re.compile(r"(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)


def strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def scan_xml(data: bytes):
    root = ET.fromstring(data)
    pkg = root.attrib.get("package", "")
    perms, comps = set(), []
    flags = {}

    def boolv(v):
        return str(v).lower() == "true"

    for el in root.iter():
        tag = strip_ns(el.tag)
        name = el.attrib.get(ANDROID_NS + "name") or el.attrib.get("name") or ""
        if tag == "uses-permission" and name:
            perms.add(name)
        if tag == "uses-sdk":
            flags["min_sdk"] = el.attrib.get(ANDROID_NS + "minSdkVersion", "")
            flags["target_sdk"] = el.attrib.get(ANDROID_NS + "targetSdkVersion", "")
        if tag == "application":
            flags["debuggable"] = boolv(el.attrib.get(ANDROID_NS + "debuggable", "false"))
            flags["allow_backup"] = boolv(el.attrib.get(ANDROID_NS + "allowBackup", "true"))
            flags["cleartext"] = boolv(el.attrib.get(ANDROID_NS + "usesCleartextTraffic", "false"))
            if el.attrib.get(ANDROID_NS + "name"):
                flags["app_name"] = el.attrib.get(ANDROID_NS + "name")
        if tag in ("activity", "service", "receiver", "provider"):
            exported_attr = el.attrib.get(ANDROID_NS + "exported")
            has_intent = any(strip_ns(ch.tag) == "intent-filter" for ch in el)
            exported = boolv(exported_attr) if exported_attr is not None else has_intent
            perm = el.attrib.get(ANDROID_NS + "permission", "")
            if exported:
                comps.append({"type": tag, "name": name, "permission": perm})
            if tag == "activity" and has_intent and not exported_attr:
                for ch in el:
                    if strip_ns(ch.tag) == "intent-filter":
                        for c2 in ch:
                            if strip_ns(c2.tag) == "action" and c2.attrib.get(ANDROID_NS + "name") == "android.intent.action.MAIN":
                                flags["main_activity"] = name
    return pkg, sorted(perms), comps, flags


def extract_strings(data: bytes):
    out = []
    out += [m.group(0).decode("latin-1") for m in re.finditer(rb"[\x20-\x7e]{4,}", data)]
    try:
        wide = data.decode("utf-16-le", "ignore")
        out += re.findall(r"[\x20-\x7e]{4,}", wide)
    except Exception:
        pass
    for m in FLAG_RE.finditer(data.decode("utf-8", "replace")):
        out.append(m.group(0))
    return out


def scan_binary_axml(data: bytes):
    strs = list(dict.fromkeys(extract_strings(data)))
    perms = sorted({p for s in strs for p in PERM_RE.findall(s)})
    pkgs = [s for s in strs if PKG_RE.match(s) and "android." not in s and "com.android" not in s]
    flags = {"debuggable": False, "allow_backup": False, "cleartext": False}
    if any(s.lower() == "debuggable" for s in strs):
        flags["debuggable_hint"] = True
    flags_list = sorted(set(FLAG_RE.findall(" ".join(strs))))
    return (pkgs[0] if pkgs else ""), perms, [], flags, flags_list, strs


def main():
    ap = argparse.ArgumentParser(description="AndroidManifest 扫描：包名/权限/导出组件/debuggable·allowBackup·cleartext 风险",
                                 epilog="示例: mob_manifest_scan.py --file app.apk --json")
    ap.add_argument("--file", required=True, help="APK（zip）或 AndroidManifest.xml")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        if zipfile.is_zipfile(a.file):
            with zipfile.ZipFile(a.file) as z:
                if "AndroidManifest.xml" not in z.namelist():
                    return fail("APK 里没有 AndroidManifest.xml")
                data = z.read("AndroidManifest.xml")
                source = "apk"
        else:
            with open(a.file, "rb") as f:
                data = f.read()
            source = "file"
    except Exception as e:
        return fail("读取失败: %s" % e)
    binary = data[:4] == b"\x03\x00\x08\x00"
    findings, flag_hits = [], []
    if binary:
        pkg, perms, comps, flags, flag_hits, strs = scan_binary_axml(data)
        fmt = "binary-axml(heuristic)"
    else:
        try:
            pkg, perms, comps, flags = scan_xml(data)
        except Exception as e:
            return fail("明文 XML 解析失败: %s" % e)
        fmt = "xml"
        flag_hits = sorted(set(FLAG_RE.findall(data.decode("utf-8", "replace"))))
    if not flags.get("debuggable"):
        flags.setdefault("debuggable", False)
    if flags.get("debuggable"):
        findings.append("debuggable=true：可 adb shell run-as / 附加调试，生产包不应开")
    if flags.get("allow_backup") is True and not binary:
        findings.append("allowBackup=true：可 adb backup 导出应用私有数据（配合 mob_backup_ab）")
    if flags.get("cleartext"):
        findings.append("usesCleartextTraffic=true：允许明文 HTTP 流量")
    for c in comps:
        if not c.get("permission"):
            findings.append("导出组件无权限保护: %s %s（可被外部 App 调起；深链/注入重点看这里）" % (c["type"], c["name"]))
    log = ["[AndroidManifest] 来源=%s 格式=%s package=%s" % (source, fmt, pkg or "(未识别)")]
    log.append("  权限(%d): %s" % (len(perms), ", ".join(perms[:12]) + (" …" if len(perms) > 12 else "")))
    log.append("  flags: debuggable=%s allowBackup=%s cleartext=%s main=%s" % (
        flags.get("debuggable"), flags.get("allow_backup"), flags.get("cleartext"), flags.get("main_activity", "-")))
    for c in comps[:20]:
        log.append("  导出组件: %-9s %s perm=%s" % (c["type"], c["name"], c["permission"] or "-"))
    for f_ in findings:
        log.append("  [风险] " + f_)
    if flag_hits:
        log.append("  [!] flag 特征: %s" % ", ".join(flag_hits))
    payload = {"ok": True, "source": source, "format": fmt, "package": pkg, "permissions": perms,
               "exported_components": comps, "flags": flags, "findings": findings, "flags_hint": flag_hits}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())