#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_pack_signatures.py — 加固壳 / 反调试 / 注入特征库扫描（CTFkit · Mobile 原创 · 第 23 轮）

在 APK（zip 全 entry 字节）或目录 / 单文件里按字节搜已知加固壳与动态分析痕迹（大小写不敏感）：
  360 加固 libjiagu / libjgdtc / com.qihoo.util.StubApp；梆梆 libsecexe / libsecex / libsecmain / libSecShell / com.secneo.apkwrapper；
  腾讯乐固 libshellx / libshella / com.tencent.StubShell / legu；爱加密 libexec.so / libexecmain.so / com.ijm.data；
  阿里 libmobisec / com.ali.mobisecenhance；百度 libbaiduprotect；顶象 libdxprotect；娜迦 libchaosvmp / libddog；DexProtector；
  反 Hook / 注入：frida / re.frida.server / gum-js / xposed / de.robv.android.xposed / libsubstrate / magisk / zygisk / riru；
  调试检测字符串：ro.debuggable / ro.secure / test-keys。
输出每个命中的类别、特征名、次数、出现文件；verdict.pack = 命中的壳名列表，verdict.anti_hook 是否有反调试/注入痕迹。

用法示例：
    python scripts/mobile/mob_pack_signatures.py --file app.apk
    python scripts/mobile/mob_pack_signatures.py --dir unzipped_apk --json
"""
import argparse
import json
import os
import sys
import zipfile

SIGS = [
    ("pack", "360加固", [b"libjiagu", b"libjgdtc", b"com.qihoo.util.stubapp", b"libprotectclass"]),
    ("pack", "梆梆加固", [b"libsecexe", b"libsecmain", b"libsecshell", b"com.secneo.apkwrapper"]),
    ("pack", "腾讯乐固", [b"libshellx", b"libshella", b"com.tencent.stubshell", b"legu"]),
    ("pack", "爱加密", [b"libexec.so", b"libexecmain.so", b"com.ijm.data"]),
    ("pack", "阿里加固", [b"libmobisec", b"com.ali.mobisecenhance"]),
    ("pack", "百度加固", [b"libbaiduprotect"]),
    ("pack", "顶象加固", [b"libdxprotect"]),
    ("pack", "娜迦加固", [b"libchaosvmp", b"libddog"]),
    ("pack", "DexProtector", [b"dexprotector", b"dl.gex"]),
    ("anti_hook", "Frida", [b"frida", b"gum-js", b"gmain", b"re.frida.server"]),
    ("anti_hook", "Xposed", [b"xposed", b"de.robv.android.xposed"]),
    ("anti_hook", "Substrate", [b"libsubstrate", b"cydia.substrate"]),
    ("anti_hook", "Magisk/Zygisk/Riru", [b"magisk", b"zygisk", b"riru"]),
    ("debug", "调试检测串", [b"ro.debuggable", b"ro.secure", b"test-keys"]),
]


def collect(a):
    if a.file:
        if zipfile.is_zipfile(a.file):
            with zipfile.ZipFile(a.file) as z:
                return "apk", [(n, z.read(n)) for n in z.namelist() if not n.endswith("/")]
        with open(a.file, "rb") as f:
            return "file", [(os.path.basename(a.file), f.read())]
    out = []
    for dp, _dns, fns in os.walk(a.dir):
        for fn in sorted(fns):
            fp = os.path.join(dp, fn)
            try:
                with open(fp, "rb") as f:
                    out.append((os.path.relpath(fp, a.dir), f.read()))
            except OSError:
                pass
    return "dir", out


def main():
    ap = argparse.ArgumentParser(description="加固壳 / 反调试 / 注入特征库扫描（APK / 目录 / 单文件，字节级大小写不敏感匹配）",
                                 epilog="示例: mob_pack_signatures.py --file app.apk --json")
    ap.add_argument("--file", default="", help="APK 或单文件")
    ap.add_argument("--dir", default="", help="解包目录")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not a.file and not a.dir:
        return fail("需要 --file 或 --dir")
    if a.file and not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    if a.dir and not os.path.isdir(a.dir):
        return fail("目录不存在: %s" % a.dir)
    try:
        src, items = collect(a)
    except Exception as e:
        return fail("读取失败: %s" % e)
    hits = {}
    for cat, name, pats in SIGS:
        files, total = [], 0
        for _fn, blob in items:
            low = blob.lower()
            c = sum(low.count(p) for p in pats)
            if c:
                total += c
                files.append(_fn)
        if total:
            hits.setdefault(name, {"category": cat, "count": total, "files": files[:8]})
    packs = sorted(k for k, v in hits.items() if v["category"] == "pack")
    anti = sorted(k for k, v in hits.items() if v["category"] == "anti_hook")
    logs = sorted(k for k, v in hits.items() if v["category"] == "debug")
    log = ["[加固/反调试特征] 来源=%s，扫描 %d 个文件，命中 %d 类特征" % (src, len(items), len(hits))]
    for k in sorted(hits):
        v = hits[k]
        log.append("  [%s] %-16s × %d  文件: %s" % (v["category"], k, v["count"], ", ".join(v["files"][:3])))
    if packs:
        log.append("  → 疑似加固壳: %s" % ", ".join(packs))
    if anti:
        log.append("  → 反调试 / 注入痕迹: %s" % ", ".join(anti))
    if not hits:
        log.append("  未命中任何已知加固/反调试特征（可能是原生未加固或用了自研壳）")
    out = {"ok": True, "source": src, "file_count": len(items), "hits": hits,
           "verdict": {"pack": packs, "anti_hook": anti, "debug_strings": logs}}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())