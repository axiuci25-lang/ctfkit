#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""usb_history.py — 从注册表导出 / regf / 文本日志里提取 USB 存储设备使用痕迹（VID/PID/序列号）（CTFkit · 取证原创 · 第 20 轮）

取证题常问「这台机器插过哪些 U 盘」：Windows 把记录写在
`HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\Disk&Ven_<厂商>&Prod_<型号>&Rev_<版本>\\<序列号>&<实例>`
本工具不需要 hivex：直接在字节流里（ASCII/latin-1 与 UTF-16LE 两种编码都试）正则搜 USBSTOR 路径，
拆出 ven/prod/rev/serial 并去重；同时可识别 `USB\\VID_xxxx&PID_xxxx` 形式。

用法示例：
    python scripts/forensics/usb_history.py --file SYSTEM_export.txt
    python scripts/forensics/usb_history.py --file SYSTEM --json
"""
import argparse
import json
import os
import re
import sys

USBSTOR_RE = re.compile(
    r"USBSTOR[\\/]+(?:(?:Disk&)?Ven_([^&\\\s\x00\"']+)&Prod_([^&\\\s\x00\"']+)&Rev_([^\\\s\x00\"']+)[\\/]+)?([A-Za-z0-9]{4,})(?:&\d+)?",
    re.I)
USBPNP_RE = re.compile(r"USB[\\/]+VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})")


def scan_text(text: str):
    devs = {}
    for m in USBSTOR_RE.finditer(text):
        ven, prod, rev, serial = m.group(1) or "", m.group(2) or "", m.group(3) or "", m.group(4)
        key = serial.upper()
        d = devs.setdefault(key, {"serial": serial, "ven": "", "prod": "", "rev": "", "vid": "", "pid": "", "raw": m.group(0)})
        if ven and not d["ven"]:
            d["ven"], d["prod"], d["rev"] = ven, prod, rev
    for m in USBPNP_RE.finditer(text):
        devs.setdefault("PNP:%s:%s" % (m.group(1).upper(), m.group(2).upper()),
                        {"serial": "", "ven": "", "prod": "", "rev": "", "vid": m.group(1).upper(), "pid": m.group(2).upper(), "raw": m.group(0)})
    return list(devs.values())


def main():
    ap = argparse.ArgumentParser(description="从注册表导出 / regf / 文本里提取 USB 存储设备痕迹（Ven/Prod/序列号）",
                                 epilog="示例: usb_history.py --file SYSTEM_export.txt --json")
    ap.add_argument("--file", required=True, help="注册表导出 .txt / SYSTEM hive / 任意含 USBSTOR 字符串的文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
    except Exception as e:
        return fail("读取失败: %s" % e)
    text_a = data.decode("latin-1", "replace")
    text_w = data.decode("utf-16-le", "ignore") if b"\x00" in data[:4000] else ""
    found = {}
    for t in (text_a, text_w):
        if not t:
            continue
        for d in scan_text(t):
            found.setdefault(d["serial"] or d["raw"], d)
    devices = sorted(found.values(), key=lambda d: (d["serial"], d["raw"]))
    log = ["[USB 痕迹] 发现 %d 个设备" % len(devices)]
    for d in devices:
        if d["serial"]:
            log.append("  序列号=%-24s 厂商=%-14s 型号=%-18s 版本=%-8s" % (d["serial"], d["ven"] or "-", d["prod"] or "-", d["rev"] or "-"))
        else:
            log.append("  VID=%s PID=%s" % (d["vid"], d["pid"]))
    if not devices:
        log.append("  （没找到 USBSTOR / VID_ 记录）")
    payload = {"ok": True, "count": len(devices), "devices": devices,
               "serials": sorted({d["serial"] for d in devices if d["serial"]})}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())