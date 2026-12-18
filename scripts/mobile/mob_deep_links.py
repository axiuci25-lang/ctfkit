#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_deep_links.py — Android 深链（deeplink）提取：AndroidManifest 的 intent-filter 中 scheme/host/path → 可点 URL（CTFkit · Mobile 原创 · 第 23 轮）

解析明文 AndroidManifest.xml（二进制 AXML 请先用 jadx/apktool 解出明文）：遍历 activity 的 <intent-filter>：
  - action（VIEW/MAIN…）、category（BROWSABLE / DEFAULT / APP_*）、data（scheme / host / port / path / pathPrefix / pathPattern）
  - 组合成 URL：scheme://host[:port]/path（http/https 无 port 时不带端口；pathPrefix/path/pathPattern 依次取）
  - activity 是否导出：显式 android:exported 优先，否则有 intent-filter 即视为默认导出（API<31 行为，也是 CTF 常见入口）
输出：deeplinks[{activity, url, scheme, host, port, path, actions, categories, browsable}], custom_schemes, app_links, findings。

用法示例：
    python scripts/mobile/mob_deep_links.py --file AndroidManifest.xml --json
"""
import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def av(el, key: str, default: str = "") -> str:
    return el.attrib.get(ANDROID_NS + key, el.attrib.get(key, default))


def main():
    ap = argparse.ArgumentParser(description="Android 深链提取：intent-filter 的 scheme/host/path → 可点 URL + 导出/App Links 提示",
                                 epilog="示例: mob_deep_links.py --file AndroidManifest.xml --json")
    ap.add_argument("--file", required=True, help="明文 AndroidManifest.xml")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
        if data[:4] == b"\x03\x00\x08\x00":
            return fail("这是二进制 AXML：请先用 apktool/jadx 解出明文 AndroidManifest.xml 再喂给本工具")
        root = ET.fromstring(data)
    except ET.ParseError as e:
        return fail("XML 解析失败: %s" % e)
    app_el = None
    for el in root.iter():
        if strip_ns(el.tag) == "application":
            app_el = el
            break
    deeplinks, findings = [], []
    if app_el is not None:
        for act in app_el:
            if strip_ns(act.tag) != "activity" and strip_ns(act.tag) != "activity-alias":
                continue
            act_name = av(act, "name")
            exported_attr = av(act, "exported")
            has_filter = any(strip_ns(c.tag) == "intent-filter" for c in act)
            exported = (exported_attr.lower() == "true") if exported_attr else has_filter
            auto_verify = av(act, "autoVerify").lower() == "true"
            for f_ in act:
                if strip_ns(f_.tag) != "intent-filter":
                    continue
                actions, cats, datas = [], [], []
                for ch in f_:
                    t = strip_ns(ch.tag)
                    if t == "action":
                        actions.append(av(ch, "name"))
                    elif t == "category":
                        cats.append(av(ch, "name"))
                    elif t == "data":
                        datas.append({"scheme": av(ch, "scheme"), "host": av(ch, "host"), "port": av(ch, "port"),
                                      "path": av(ch, "path"), "pathPrefix": av(ch, "pathPrefix"), "pathPattern": av(ch, "pathPattern")})
                for d in datas:
                    if not d["scheme"]:
                        continue
                    path = d["path"] or d["pathPrefix"] or d["pathPattern"] or ""
                    host = d["host"] or "*"
                    if host == "*" and not d["host"]:
                        url = "%s://%s" % (d["scheme"], path.lstrip("/") if path else "")
                    else:
                        port = (":" + d["port"]) if d["port"] else ""
                        url = "%s://%s%s%s" % (d["scheme"], host, port, path if (path.startswith("/") or not path) else "/" + path)
                    browsable = "android.intent.category.BROWSABLE" in cats
                    deeplinks.append({"activity": act_name, "url": url, "scheme": d["scheme"], "host": d["host"], "port": d["port"],
                                      "path": path, "actions": actions, "categories": cats, "browsable": browsable, "exported": exported})
    if not deeplinks:
        findings.append("没有发现带 scheme 的 intent-filter（无深链入口）")
    schemes = []
    for dl in deeplinks:
        if dl["scheme"] not in schemes:
            schemes.append(dl["scheme"])
    custom = [s for s in schemes if s not in ("http", "https")]
    app_links = sorted({dl["url"] for dl in deeplinks if dl["scheme"] in ("http", "https") and dl["host"] and dl["host"] != "*"})
    for dl in deeplinks:
        if not dl["browsable"]:
            continue
        if not dl["exported"]:
            findings.append("深链 %s 不可被外部调起：activity %s 声明了 exported=false" % (dl["url"], dl["activity"]))
        else:
            findings.append("可从浏览器/外部 App 调起：%s → %s（检查参数校验/越权；导出且无权限保护）" % (dl["url"], dl["activity"]))
    if custom:
        findings.append("自定义 scheme: %s（任意 App 都能注册同名 scheme，可被劫持/钓鱼）" % ", ".join(custom))
    if app_links:
        findings.append("App Links（http/https）: %s（确认 assetlinks.json / autoVerify 是否配置，否则会弹选择器可被劫持）" % ", ".join(app_links))
    log = ["[深链提取] %d 条 deeplink，scheme: %s" % (len(deeplinks), ", ".join(schemes) or "-")]
    for dl in deeplinks:
        log.append("  %-52s → %-28s browsable=%s exported=%s" % (dl["url"], dl["activity"], dl["browsable"], dl["exported"]))
    for f_ in findings:
        log.append("  [注意] " + f_)
    out = {"ok": True, "deeplink_count": len(deeplinks), "deeplinks": deeplinks, "schemes": schemes,
           "custom_schemes": custom, "app_links": app_links, "findings": findings}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())