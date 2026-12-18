#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""shellcode_lib.py — 常用 x86/x64 小 shellcode 小抄与字节检查（CTFkit · Pwn 扩展原创）

只做教学引用：列出经典短 shellcode 的十六进制 / \\x 转义 / 长度 / 说明，并给出「放进 payload」的提示。
不提供编码器，也不针对任何真实目标。

用法示例：
    python scripts/pwn/shellcode_lib.py --action list
    python scripts/pwn/shellcode_lib.py --action show --name x64_execve_sh
"""
import argparse
import json
import sys

SHELLCODES = {
    "x64_execve_sh": {
        "arch": "x86-64", "len": 23, "desc": "execve(\"/bin/sh\", NULL, NULL)（经典 23 字节，null-free）",
        "hex": "4831f65648bf2f62696e2f2f736857545f6a3b58990f05",
    },
    "x86_execve_sh": {
        "arch": "x86", "len": 23, "desc": "execve(\"/bin/sh\", NULL, NULL)（经典 23 字节，push 写法）",
        "hex": "31c050682f2f7368682f62696e89e3505389e1b00bcd80",
    },
    "x64_exit0": {
        "arch": "x86-64", "len": 8, "desc": "exit(0)：xor rdi,rdi; push 60; pop rax; syscall（8 字节）",
        "hex": "4831ff6a3c580f05",
    },
    "x64_syscall_ret": {
        "arch": "x86-64", "len": 3, "desc": "syscall; ret（3 字节，ret2syscall 常用结尾）",
        "hex": "0f05c3",
    },
    "x86_int80_ret": {
        "arch": "x86", "len": 3, "desc": "int 0x80; ret（3 字节，32 位系统调用）",
        "hex": "cd80c3",
    },
}


def main():
    ap = argparse.ArgumentParser(description="常用短 shellcode 小抄：hex / \\x 转义 / 长度 / 说明（仅教学引用）",
                                 epilog="示例: shellcode_lib.py --action show --name x64_execve_sh")
    ap.add_argument("--action", choices=["list", "show"], default="list")
    ap.add_argument("--name", choices=list(SHELLCODES), default="x64_execve_sh")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def details(k, v):
        b = bytes.fromhex(v["hex"])
        esc = "".join("\\x%02x" % x for x in b)
        return {"name": k, "arch": v["arch"], "bytes": len(b), "len_declared": v["len"], "desc": v["desc"], "hex": v["hex"], "escaped": esc}

    if a.action == "list":
        rows = [details(k, v) for k, v in SHELLCODES.items()]
        lines = ["[Shellcode 小抄] 共 %d 条（仅 CTF 教学引用）：" % len(rows)]
        for r in rows:
            lines.append("  %-16s %-7s %3d 字节  %s" % (r["name"], r["arch"], r["bytes"], r["desc"]))
        lines.append("[提示] 更多：pip 里 pwntools 自带 shellcraft（shellcraft.sh()）；放进 payload 时注意长度别被 null 截断。")
        print(json.dumps({"ok": True, "items": rows}, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
        return 0
    d = details(a.name, SHELLCODES[a.name])
    lines = ["[%s] %s（%d 字节）" % (d["name"], d["desc"], d["bytes"]),
             "[hex] %s" % d["hex"],
             "[C 转义] %s" % d["escaped"],
             "[长度是否与声明一致] %s" % (d["bytes"] == d["len_declared"])]
    print(json.dumps(dict(ok=True, **d), ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())