#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""addr_calc.py — 内核地址换算：泄露地址→偏移、基址+偏移→符号地址（CTFkit · 内核 kernel 原创 · 第 17 轮）

KASLR 场景下的两类换算：
  1) 已知内核基址（如 0xffffffff81000000）和泄露地址（如 0xffffffff81a34567）→ 算出 offset = leak - base（去符号表里对是哪个符号）
  2) 已知基址和符号表偏移（--offsets "commit_creds=0x12340;prepare_kernel_cred=0x12400"）→ 算运行时地址 = base + offset
两种可以同时做（先算 leak 偏移，再同样加减）。

用法示例：
    python scripts/kernel/addr_calc.py --base 0xffffffff81000000 --leak 0xffffffff81a34567 --offsets "commit_creds=0x12340;modprobe_path=0x1a3a1c0"
    python scripts/kernel/addr_calc.py --base 0xffffffff81000000 --offsets "commit_creds=0x12340" --json
"""
import argparse
import json
import sys


def parse_hex(s: str, what: str):
    try:
        return int(s, 16)
    except ValueError:
        raise ValueError("%s 要是十六进制数（0x...），收到: %r" % (what, s))


def main():
    ap = argparse.ArgumentParser(description="内核地址换算：leak-base 求偏移；base+offset 求符号运行时地址（64 位）",
                                 epilog="示例: addr_calc.py --base 0xffffffff81000000 --leak 0xffffffff81a34567 --offsets \"commit_creds=0x12340\" --json")
    ap.add_argument("--base", required=True, help="内核基址（如 0xffffffff81000000）")
    ap.add_argument("--leak", default="", help="可选：泄露的内核地址，算 leak - base 偏移")
    ap.add_argument("--offsets", default="", help="可选：符号偏移表 name=0xoff;name2=0xoff2")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        base = parse_hex(a.base, "--base")
    except ValueError as e:
        return fail(str(e))
    if base > 0xFFFFFFFFFFFFFFFF:
        return fail("--base 超出 64 位")
    leak, leak_offset = None, None
    if a.leak:
        try:
            leak = parse_hex(a.leak, "--leak")
        except ValueError as e:
            return fail(str(e))
        leak_offset = leak - base
    resolved, bad = {}, []
    for part in a.offsets.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            bad.append(part)
            continue
        name, _, off_s = part.partition("=")
        try:
            off = int(off_s.strip(), 16)
        except ValueError:
            bad.append(part)
            continue
        addr = (base + off) & 0xFFFFFFFFFFFFFFFF
        resolved[name.strip()] = {"offset": "0x%x" % off, "addr": "0x%x" % addr}
    log = ["[内核地址换算] base=0x%x" % base]
    if leak is not None:
        log.append("  leak=0x%x → 相对 base 偏移 = 0x%x%s" % (leak, leak_offset, "（负值！leak 比 base 小，检查基址或泄露量）" if leak_offset < 0 else ""))
    for name, r in resolved.items():
        log.append("  %-24s offset=%-12s runtime addr = %s" % (name, r["offset"], r["addr"]))
    if bad:
        log.append("  [!] 忽略无法解析的项: %s" % ", ".join(bad))
    if not a.leak and not a.offsets:
        log.append("  （只给了 base；加 --leak 或 --offsets 才有换算结果）")
    log.append("  提示: 常见 vmlinux base = 0xffffffff81000000；若泄露地址不在 [base, base+0x4000000) 内，多半是堆指针（ffff8880…）不是内核文本地址")
    payload = {"ok": True, "base": "0x%x" % base, "leak": ("0x%x" % leak) if leak is not None else None,
               "leak_offset": ("0x%x" % leak_offset) if leak_offset is not None else None,
               "resolved": resolved, "bad_entries": bad}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())