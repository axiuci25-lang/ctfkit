#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""capstone_dump.py -- 用 Capstone 反汇编任意一段字节,不需要 IDA。

先装库:  pip install capstone

用法:
    python capstone_dump.py app.exe                        # 反汇编入口点前 40 条
    python capstone_dump.py app.exe --rva 0x1234 -n 80     # 从 RVA 0x1234 开始 80 条
    python capstone_dump.py app.exe --off 0x400 -n 20      # 从文件偏移开始
    python capstone_dump.py app.exe --arch arm64           # 指定架构(默认从文件头猜)
"""
import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


import struct

try:
    import capstone
except ImportError:
    print("缺少 capstone,先执行:  pip install capstone")
    raise SystemExit(1)

ARCH_MAP = {
    "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
    "x64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
    "arm": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
    "thumb": (capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB),
    "arm64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
    "mips": (capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32),
}


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def parse_int_opt(args, flag, base=10, positive=False):
    idx = args.index(flag)
    if idx + 1 >= len(args):
        print(__doc__)
        raise SystemExit(0)
    raw = args[idx + 1]
    try:
        val = int(raw, base)
    except ValueError:
        val = None
    if val is None or val < (1 if positive else 0):
        kind = "正整数" if positive else "非负整数"
        print("[!] %s 需要%s，收到: %s" % (flag, kind, raw))
        raise SystemExit(2)
    return val


def load_pe(b):
    lf = u32(b, 0x3C)
    coff = lf + 4
    nsec = u16(b, coff + 2)
    optsz = u16(b, coff + 16)
    opt = coff + 20
    plus = u16(b, opt) == 0x20B
    entry = u32(b, opt + 16)
    base = u64(b, opt + 24) if plus else u32(b, opt + 28)
    secs = []
    sh = opt + optsz
    for i in range(nsec):
        p = sh + i * 40
        secs.append({
            "name": b[p:p + 8].rstrip(b"\0").decode("latin-1"),
            "va": u32(b, p + 12), "vsz": u32(b, p + 8),
            "rsz": u32(b, p + 16), "roff": u32(b, p + 20),
        })
    return base, entry, secs, "x64" if plus else "x86"


def rva2off(rva, secs):
    for s in secs:
        if s["va"] <= rva < s["va"] + max(s["vsz"], s["rsz"]):
            return s["roff"] + (rva - s["va"]), s
    return rva, None


def main():
    args = _sys.argv[1:]
    if not args:
        print(__doc__)
        return
    path = args[0]
    try:
        with open(path, "rb") as f:
            b = f.read()
    except OSError as e:
        print("[!] 读取文件失败: %s" % e)
        raise SystemExit(2)

    base, entry, secs, guess = (0, 0, [], "x64")
    is_pe = b[:2] == b"MZ"
    is_elf = b[:4] == b"\x7fELF"
    if is_pe:
        try:
            base, entry, secs, guess = load_pe(b)
        except (struct.error, IndexError) as e:
            print("[!] PE 文件头解析失败: %s" % e)
            raise SystemExit(2)
    elif is_elf:
        if len(b) < 0x20:
            print("[!] ELF 文件头不完整")
            raise SystemExit(2)
        guess = "x64" if b[4] == 2 else "x86"
        entry = u64(b, 0x18) if b[4] == 2 else u32(b, 0x18)

    arch = guess
    if "--arch" in args:
        idx = args.index("--arch")
        if idx + 1 >= len(args):
            print(__doc__)
            return
        arch = args[idx + 1]
    if arch not in ARCH_MAP:
        print("[!] 不支持的架构 %s，可选: %s" % (arch, ", ".join(ARCH_MAP)))
        raise SystemExit(2)
    cnt = 40
    if "-n" in args:
        cnt = parse_int_opt(args, "-n", base=10, positive=True)

    if "--off" in args:
        off = parse_int_opt(args, "--off", base=0)
        addr = off
        for s in secs:
            if s["roff"] <= off < s["roff"] + s["rsz"]:
                addr = s["va"] + (off - s["roff"])
                break
    elif "--rva" in args:
        rva = parse_int_opt(args, "--rva", base=0)
        addr = rva
        off, _ = rva2off(rva, secs)
    else:
        if is_pe:
            off, sec = rva2off(entry, secs)
            addr = entry
            print("未指定地址,默认从入口点开始: RVA 0x%X (节 %s)" % (entry, sec["name"] if sec else "?"))
        elif is_elf:
            off, addr = entry, entry
            print("未指定地址,默认从 ELF 入口点开始: 0x%X" % entry)
        else:
            off, addr = 0, 0
            print("未指定地址,从文件偏移 0 开始: 0x0")

    code = b[off:off + 0x400]
    a, m = ARCH_MAP[arch]
    md = capstone.Cs(a, m)
    md.detail = False

    print("架构: %s   起始地址: 0x%X   文件偏移: 0x%X\n" % (arch, addr, off))
    print("%-16s %-24s %s" % ("地址", "机器码", "汇编"))
    print("-" * 72)
    n = 0
    for ins in md.disasm(code, addr):
        raw = " ".join("%02x" % c for c in ins.bytes)
        print("%016X  %-24s %s %s" % (ins.address, raw, ins.mnemonic, ins.op_str))
        n += 1
        if n >= cnt:
            break
    print("\n共 %d 条。提示: 看到 call 后面跟的地址,可以用 rva_convert.py 换算成文件偏移去查数据。" % n)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as _e:  # 坏路径/截断文件/坏参数不再甩 Traceback
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
