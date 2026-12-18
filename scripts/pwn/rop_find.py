#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rop_find.py — 常用 ROP gadget 快速搜索（CTFkit · Pwn 首批 5 个原创示范之一）

内置字节模式扫描（不依赖 ROPgadget），覆盖 x64 / x86 最常用的十来个 gadget：
  x64：pop rdi/rsi/rdx/rax/rcx/rsp/rbp; ret、syscall; ret、leave; ret、ret
  x86：pop eax/ebx/ecx/edx/esi/edi; ret、int 0x80; ret、leave; ret、ret
如果本机装了 ROPgadget（pip install ROPgadget）且加 --use-ropgadget，则改调它做全量搜索（可选依赖）。

用法示例：
    python scripts/pwn/rop_find.py --file ./chall
    python scripts/pwn/rop_find.py --file ./chall --arch x86 --max 10
    python scripts/pwn/rop_find.py --file ./chall --json
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

GADGETS_X64 = [
    (b"\xc3", "ret"),
    (b"\x5f\xc3", "pop rdi; ret"),
    (b"\x5e\xc3", "pop rsi; ret"),
    (b"\x5a\xc3", "pop rdx; ret"),
    (b"\x58\xc3", "pop rax; ret"),
    (b"\x59\xc3", "pop rcx; ret"),
    (b"\x5c\xc3", "pop rsp; ret"),
    (b"\x5d\xc3", "pop rbp; ret"),
    (b"\x0f\x05\xc3", "syscall; ret"),
    (b"\x0f\x05", "syscall"),
    (b"\xc9\xc3", "leave; ret"),
    (b"\x90\xc3", "nop; ret"),
]
GADGETS_X86 = [
    (b"\xc3", "ret"),
    (b"\x58\xc3", "pop eax; ret"),
    (b"\x5b\xc3", "pop ebx; ret"),
    (b"\x59\xc3", "pop ecx; ret"),
    (b"\x5a\xc3", "pop edx; ret"),
    (b"\x5e\xc3", "pop esi; ret"),
    (b"\x5f\xc3", "pop edi; ret"),
    (b"\xcd\x80\xc3", "int 0x80; ret"),
    (b"\xcd\x80", "int 0x80"),
    (b"\xc9\xc3", "leave; ret"),
]


def detect_arch(data: bytes):
    """ELF 里能看出来就返回 x64 / x86；不是 ELF 或看不出来返回 None。"""
    if len(data) >= 20 and data[:4] == b"\x7fELF":
        bits = data[4]
        machine = int.from_bytes(data[18:20], "little" if data[5] == 1 else "big")
        if bits == 2 and machine == 62:
            return "x64"
        if bits == 1 and machine == 3:
            return "x86"
    return None


def scan(data: bytes, arch: str, limit_per_gadget: int = 200):
    table = GADGETS_X64 if arch == "x64" else GADGETS_X86
    hits = []
    for pat, name in table:
        start = 0
        cnt = 0
        while cnt < limit_per_gadget:
            i = data.find(pat, start)
            if i < 0:
                break
            hits.append({"offset": i, "gadget": name, "bytes": pat.hex()})
            cnt += 1
            start = i + 1
    hits.sort(key=lambda h: (h["offset"], h["gadget"]))
    return hits


def via_ropgadget(path: str, arch: str, maxn: int):
    exe = shutil.which("ROPgadget")
    if not exe:
        return None, "没装 ROPgadget（pip install ROPgadget）"
    cmd = [exe, "--binary", path, "--depth", "6"]
    if arch == "x64":
        cmd += ["--only", "pop|ret|syscall|leave"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    except Exception as ex:
        return None, "ROPgadget 调用失败：%s" % ex
    out = []
    for line in p.stdout.splitlines():
        if " : " in line:
            addr, gad = line.split(" : ", 1)
            try:
                out.append({"offset": int(addr.strip(), 16), "gadget": gad.strip()})
            except ValueError:
                continue
            if len(out) >= maxn * 4:
                break
    return out, None


def main():
    ap = argparse.ArgumentParser(description="ROP gadget 搜索：内置 x64/x86 常用模式扫描；可选调用 ROPgadget 全量搜索",
                                 epilog="示例: rop_find.py --file ./chall")
    ap.add_argument("--file", required=True, help="二进制文件路径（ELF 可自动判架构）")
    ap.add_argument("--arch", choices=["auto", "x64", "x86"], default="auto", help="架构（auto=从 ELF 头判断，判断不出按 x64）")
    ap.add_argument("--max", type=int, default=20, help="最多输出多少条（默认 20）")
    ap.add_argument("--use-ropgadget", action="store_true", help="改调 ROPgadget（若已安装）做全量搜索")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if not os.path.isfile(a.file):
        print("[!] 文件不存在: %s" % a.file, file=sys.stderr)
        return 2
    data = open(a.file, "rb").read()
    arch = detect_arch(data) if a.arch == "auto" else a.arch
    arch = arch or "x64"
    lines = ["[文件] %s（%d 字节）  架构: %s%s" % (os.path.basename(a.file), len(data), arch, "" if a.arch != "auto" else "（auto 判定）")]
    payload = {"ok": True, "file": a.file, "arch": arch, "gadgets": [], "source": "builtin"}

    if a.use_ropgadget:
        hits, err = via_ropgadget(a.file, arch, a.max)
        if hits is None:
            lines.append("[!] %s → 回退内置字节扫描" % err)
        else:
            payload["source"] = "ROPgadget"
            payload["gadgets"] = hits[:a.max]

    if payload["source"] == "builtin":
        hits = scan(data, arch)
        # 汇总：每种 gadget 命中最靠前的一个 + 总数
        by_name = {}
        for h in hits:
            by_name.setdefault(h["gadget"], []).append(h["offset"])
        summary = sorted(by_name.items(), key=lambda kv: kv[1][0])
        lines.append("[统计] 内置模式共命中 %d 处，%d 种 gadget（偏移是文件偏移，不是运行时地址；PIE 程序要加基址）：" % (len(hits), len(summary)))
        for name, offs in summary[: max(1, a.max)]:
            lines.append("  0x%-6x  %-16s（共 %d 处，首个 0x%x）" % (offs[0], name, len(offs), offs[0]))
            payload["gadgets"].append({"offset": offs[0], "gadget": name, "count": len(offs)})
        if not hits:
            lines.append("  没扫到内置模式的 gadget（可能是别的架构，或文件被压缩/加密）")
    else:
        lines.append("[ROPgadget] 前 %d 条：" % len(payload["gadgets"]))
        for h in payload["gadgets"]:
            lines.append("  0x%-6x  %s" % (h["offset"], h["gadget"]))

    if payload["source"] == "builtin":
        payload["total_hits"] = len(hits)
        payload["kinds"] = len(by_name)
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())