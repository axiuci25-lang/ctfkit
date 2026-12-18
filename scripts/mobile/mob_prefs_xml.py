#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_prefs_xml.py — Android SharedPreferences XML 解析：键值清单 + 敏感键 + flag 特征（CTFkit · Mobile 原创 · 第 23 轮）

`adb backup` 解出来 / 真机 `/data/data/<pkg>/shared_prefs/*.xml` 的格式：<map><string name="k">v</string><int name="n" value="3"/><boolean .../><long/><float/><set name="s"><string>a</string></set></map>。
本工具用 ElementTree 解析成 {type, name, value} 条目；敏感键名（token|password|passwd|secret|key|flag|uid|cookie|session|auth）单列；
所有值里扫 flag{…} 形态。

用法示例：
    python scripts/mobile/mob_prefs_xml.py --file cfg.xml --json
"""
import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

SENS_KEY = re.compile(r"token|password|passwd|pwd|secret|key|flag|cookie|session|auth|uid|imei|android_id", re.I)
FLAG_RE = re.compile(r"(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)


def main():
    ap = argparse.ArgumentParser(description="Android SharedPreferences XML 解析：键值清单 + 敏感键 + flag 特征",
                                 epilog="示例: mob_prefs_xml.py --file cfg.xml --json")
    ap.add_argument("--file", required=True, help="shared_prefs 的 .xml 文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    try:
        root = ET.parse(a.file).getroot()
    except Exception as e:
        return fail("XML 解析失败: %s" % e)
    if root.tag != "map":
        return fail("根标签应为 <map>，实际 <%s>" % root.tag)
    entries, sensitive, flags = [], [], set()
    for el in root:
        typ = el.tag
        name = el.attrib.get("name", "")
        if typ in ("string", "int", "long", "float", "boolean"):
            val = el.attrib.get("value", "") if typ in ("int", "long", "float", "boolean") else (el.text or "")
        elif typ == "set":
            val = [c.text or "" for c in el]
        else:
            val = el.text or ""
        e = {"type": typ, "name": name, "value": val}
        entries.append(e)
        if SENS_KEY.search(name):
            sensitive.append(e)
        sval = " ".join(val) if isinstance(val, list) else str(val)
        flags.update(FLAG_RE.findall(sval))
    findings = []
    for e in sensitive:
        findings.append("敏感键 %s（%s）= %s" % (e["name"], e["type"], (str(e["value"])[:60] + "…") if len(str(e["value"])) > 60 else str(e["value"])))
    if flags:
        findings.append("值里出现 flag 特征: %s" % ", ".join(sorted(flags)))
    log = ["[SharedPreferences] 根=<map>，%d 个条目" % len(entries)]
    for e in entries[:40]:
        sv = str(e["value"])
        log.append("  %-8s %-24s = %s" % (e["type"], e["name"], sv[:80] + ("…" if len(sv) > 80 else "")))
    for f_ in findings:
        log.append("  [注意] " + f_)
    out = {"ok": True, "entry_count": len(entries), "entries": entries[:300], "sensitive": sensitive, "flags_hint": sorted(flags), "findings": findings}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())