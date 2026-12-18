#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""protect_check.py — 内核保护检查清单：从内核 config 与启动 cmdline 看哪些保护开着（CTFkit · 内核 kernel 原创 · 第 14 轮）

做题时总要知道「KASLR 开没开、SMEP/SMAP 开没开、KPTI/PTI、栈保护、kallsyms、STATIC_USERMODEHELPER」——
把 /boot/config-* 文件（或题目里给的 config/kernel.config）与启动参数（/proc/cmdline 或 qemu -append 串）喂给它，
输出逐项 开/关/未知 + 弱项列表 + 命中率，方便决定用不提权（modprobe_path）还是 ROP 绕过 SMEP/SMAP/KPTI。

用法示例：
    python scripts/kernel/protect_check.py --config kernel.config --cmdline "console=ttyS0 nokaslr"
    python scripts/kernel/protect_check.py --config kernel.config --json
"""
import argparse
import json
import os
import sys

ITEMS = [
    # (key, 中文名, CONFIG 名, 能让它失效的 cmdline 关键字列表)
    ("kaslr", "KASLR 地址随机化", "CONFIG_RANDOMIZE_BASE", ["nokaslr"]),
    ("smep", "SMEP（禁止内核执行用户代码）", "CONFIG_X86_SMEP", ["nosmep"]),
    ("smap", "SMAP（禁止内核访问用户数据）", "CONFIG_X86_SMAP", ["nosmap"]),
    ("kpti", "KPTI/PTI（页表隔离）", "CONFIG_PAGE_TABLE_ISOLATION", ["nopti", "pti=off"]),
    ("stack_canary", "栈保护 Canary", "CONFIG_STACKPROTECTOR", []),
    ("kallsyms", "kallsyms（符号表可读）", "CONFIG_KALLSYMS", []),
    ("static_umh", "固定 usermodehelper 路径", "CONFIG_STATIC_USERMODEHELPER", []),
    ("slab_rand", "SLAB freelist 随机化", "CONFIG_SLAB_FREELIST_RANDOM", []),
]


def parse_config(path):
    cfg = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line.startswith("# CONFIG_") and line.endswith(" is not set"):
                cfg[line[2:].split(" ")[0]] = "n"
            elif line.startswith("CONFIG_") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k] = v.strip('"')
    return cfg


def main():
    ap = argparse.ArgumentParser(description="内核保护检查清单：从 kernel config + cmdline 看 KASLR/SMEP/SMAP/KPTI 等开关",
                                 epilog="示例: protect_check.py --config kernel.config --cmdline \"nokaslr\" --json")
    ap.add_argument("--config", default="", help="内核 config 文件（/boot/config-* 或题目给的 config）")
    ap.add_argument("--cmdline", default="", help="启动参数（/proc/cmdline 或 qemu -append 的内容）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not a.config and not a.cmdline:
        return fail("至少要给 --config 或 --cmdline 之一")
    cfg = {}
    if a.config:
        if not os.path.isfile(a.config):
            return fail("config 文件不存在: %s" % a.config, 2)
        try:
            cfg = parse_config(a.config)
        except Exception as e:
            return fail("读 config 失败: %s" % e, 1)
    toks = a.cmdline.lower().split()
    items, weaknesses = [], []
    known = enabled = 0
    for key, label, cname, disablers in ITEMS:
        cfg_val = cfg.get(cname)
        disabled_by = [d for d in disablers if d in toks]
        if cfg_val == "y" or cfg_val == "1":
            state = "on"
        elif cfg_val is not None:
            state = "off"
        else:
            state = "unknown"
        if disabled_by:
            state = "cmdline-off"
        if state == "on":
            known += 1; enabled += 1
        elif state in ("off", "cmdline-off"):
            known += 1
            if key in ("kaslr", "smep", "smap", "kpti", "static_umh"):
                weaknesses.append({"key": key, "label": label, "state": state,
                                   "why": ("cmdline 含 %s" % ",".join(disabled_by)) if disabled_by else ("%s 未开启" % cname),
                                   "impact": {"kaslr": "内核地址固定，符号地址可直接用（知道基址即可）",
                                              "smep": "可 ret2usr 直接跳用户态 shellcode（但仍需看 SMAP/PTI）",
                                              "smap": "内核可直接读用户内存（可配合 ret2usr）",
                                              "kpti": "无需 swapgs_restore 返回链，普通 iretq 即可回用户态",
                                              "static_umh": "modprobe_path 可被改写用来提权"}.get(key, "")})
        items.append({"key": key, "label": label, "config": cname, "config_value": cfg_val,
                      "cmdline_disabled": disabled_by, "state": state})
    unknown = [i["key"] for i in items if i["state"] == "unknown"]
    log = ["[内核保护] config=%s | cmdline %s" % (os.path.basename(a.config) if a.config else "(无)", " ".join(toks) or "(无)"),
           "  已判定 %d 项，其中开启 %d 项，弱项 %d 项" % (known, enabled, len(weaknesses))]
    for i in items:
        log.append("  [%-11s] %-28s config %s=%s" % (i["state"], i["label"], i["config"], i["config_value"] if i["config_value"] is not None else "(无此配置)"))
    for w in weaknesses:
        log.append("  [弱项] %s：%s → %s" % (w["label"], w["why"], w["impact"]))
    if unknown:
        log.append("  [未知] %s（config 里没有 → 可能没配或不是该内核的 config）" % ", ".join(unknown))
    payload = {"ok": True, "config_loaded": bool(cfg), "cmdline": toks, "items": items, "weaknesses": weaknesses,
               "enabled_count": enabled, "known_count": known, "unknown": unknown}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())