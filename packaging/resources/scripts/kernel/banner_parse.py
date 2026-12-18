#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""banner_parse.py — 解析 Linux 内核 banner（version / gcc / 构建号 / SMP-PREEMPT / 日期 / 发行版猜测）（CTFkit · 内核原创 · 第 20 轮）

拿到内核题给的一行 `Linux version 5.15.0-91-generic (buildd@…) (gcc …) #101-Ubuntu SMP …`（或 dmesg / /proc/version）：
拆出内核版本号、编译 gcc 版本、构建号、SMP/PREEMPT 抢占模型、编译时间、发行版线索（Ubuntu/Debian/Kali/…），
并扫出 banner 里可能藏的 flag{...}。

用法示例：
    python scripts/kernel/banner_parse.py --text "Linux version 5.15.0-91-generic (buildd@x) (gcc 11.4.0) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023"
    python scripts/kernel/banner_parse.py --file dmesg.txt --json
"""
import argparse
import json
import os
import re
import sys

BANNER_RE = re.compile(r"Linux version (\S+) \(([^)]*)\)(.*)")
GCC_RE = re.compile(r"gcc(?: version)?\s*\(?[^)\d]{0,40}\)?\s*([0-9]+\.[0-9]+\.[0-9]+)")
BUILD_RE = re.compile(r"#(\d+)(?:[-~][A-Za-z0-9._]+)?")
DATE_RE = re.compile(r"((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \S+ \d{4})")
FLAG_RE = re.compile(r"(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)
DISTROS = [("Ubuntu", "ubuntu"), ("Debian", "debian"), ("Kali", "kali"), ("Alpine", "alpine"), ("CentOS", "centos"),
           ("Red Hat", "red hat"), ("Fedora", "fedora"), ("Arch", "arch"), ("openSUSE", "suse"), ("Android", "android")]


def parse(text: str):
    m = BANNER_RE.search(text)
    banner = m.group(0) if m else ""
    ver = m.group(1) if m else ""
    rest = (m.group(2) + " " + m.group(3)) if m else text
    nums = ver.split("-")[0].split(".")
    major = int(nums[0]) if nums and nums[0].isdigit() else None
    minor = int(nums[1]) if len(nums) > 1 and nums[1].isdigit() else None
    patch = int(nums[2]) if len(nums) > 2 and nums[2].isdigit() else None
    gm = GCC_RE.search(rest)
    bm = BUILD_RE.search(m.group(3) if m else "")
    dm = DATE_RE.search(rest)
    low = (ver + " " + rest).lower()
    distro = next((name for name, kw in DISTROS if kw in low), "")
    smp = bool(re.search(r"\bSMP\b", rest))
    preempt = ""
    pm = re.search(r"\b(PREEMPT_[A-Z_]+|PREEMPT|PREEMPT_RT|PREEMPT_NONE|PREEMPT_VOLUNTARY)\b", rest)
    if pm:
        preempt = pm.group(1)
    return {"banner": banner, "version": ver, "major": major, "minor": minor, "patch": patch,
            "gcc": gm.group(1) if gm else "", "build_number": int(bm.group(1)) if bm else None,
            "build_date": dm.group(1) if dm else "", "smp": smp, "preempt": preempt,
            "distro_guess": distro, "flags": sorted(set(FLAG_RE.findall(text)))}


def main():
    ap = argparse.ArgumentParser(description="解析 Linux 内核 banner：版本号 / gcc / 构建号 / SMP·PREEMPT / 日期 / 发行版猜测",
                                 epilog="示例: banner_parse.py --text \"Linux version 5.15.0-91-generic (buildd@x) #101-Ubuntu SMP\" --json")
    ap.add_argument("--text", default="", help="banner 文本（dmesg 第一行 / /proc/version）")
    ap.add_argument("--file", default="", help="从文件读取（dmesg / /proc/version 导出）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not a.text and not a.file:
        return fail("需要 --text 或 --file", 2)
    text = a.text
    if a.file:
        if not os.path.isfile(a.file):
            return fail("文件不存在: %s" % a.file, 2)
        with open(a.file, "rb") as f:
            text = f.read().decode("utf-8", "replace")
    if not text.strip():
        return fail("输入为空", 2)
    r = parse(text)
    if not r["banner"] and not re.search(r"\d+\.\d+", text):
        return fail("没找到 Linux version banner 或版本号（文件里可能没有内核信息）")
    log = ["[内核 banner] version=%s（%s.%s.%s）gcc=%s 构建号=%s 日期=%s" % (
        r["version"] or "?", r["major"], r["minor"], r["patch"], r["gcc"] or "-", r["build_number"] if r["build_number"] is not None else "-", r["build_date"] or "-")]
    log.append("  SMP=%s PREEMPT=%s 发行版猜测=%s" % ("是" if r["smp"] else "否", r["preempt"] or "-", r["distro_guess"] or "未知"))
    if r["flags"]:
        log.append("  [!] banner 里有 flag 特征: %s" % ", ".join(r["flags"]))
    payload = {"ok": True}
    payload.update(r)
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())