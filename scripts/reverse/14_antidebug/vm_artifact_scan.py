#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vm_artifact_scan.py —— 虚拟机保护 / 自制字节码 痕迹扫描。

"程序自己实现了一个 CPU" 会让静态分析几乎失效：你看到的永远是同一个分发器，
真正的语义藏在数据表里。这个脚本用三条统计特征把它揪出来：

  1) 分发器：大量 "jmp qword ptr [reg + reg*8]"（跳转表），且集中在很小的地址范围；
  2) 上下文切换：pushfq/popfq 成对出现（保存/恢复标志位，VM 标志）；
  3) 寄存器搬运：mov reg, [rsp+imm] 密度异常高（虚拟寄存器都在栈上）。

同时扫常见 VM 保护的节区名与常量特征。

示例：
  python vm_artifact_scan.py sample.exe
  python vm_artifact_scan.py sample.exe --max-insn 400000
"""
import struct
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


try:
    import capstone
except ImportError:
    print("[!] 需要 capstone: pip install capstone")
    raise SystemExit(1)

VM_SECTIONS = [".vmp0", ".vmp1", ".themida", ".winlice", ".enigma1", ".enigma2"]


def sections(data):
    e = struct.unpack("<I", data[0x3C:0x40])[0]
    coff = e + 4
    nsec = struct.unpack("<H", data[coff + 2:coff + 4])[0]
    opt_size = struct.unpack("<H", data[coff + 16:coff + 18])[0]
    opt = coff + 20
    pe64 = struct.unpack("<H", data[opt:opt + 2])[0] == 0x20B
    so = opt + opt_size
    out = []
    for i in range(nsec):
        b = data[so + i * 40: so + (i + 1) * 40]
        name = b[:8].rstrip(b"\x00").decode("latin-1")
        vsize, vaddr, rsize, raddr = struct.unpack("<IIII", b[8:24])
        chars = struct.unpack("<I", b[36:40])[0]
        out.append({"name": name, "vaddr": vaddr, "vsize": vsize,
                    "raddr": raddr, "rsize": rsize, "exec": bool(chars & 0x20000000)})
    return pe64, out


def main():
    if len(sys.argv) < 2:
        print("用法: python vm_artifact_scan.py <exe> [--max-insn N]")
        return
    path = sys.argv[1]
    data = open(path, "rb").read()
    max_insn = int(sys.argv[sys.argv.index("--max-insn") + 1]) if "--max-insn" in sys.argv else 300000
    pe64, secs = sections(data)
    print("[*] %s  %s  节区 %d 个" % (path, "PE32+" if pe64 else "PE32", len(secs)))

    for s in secs:
        if s["name"].lower() in VM_SECTIONS:
            print("    [!] 已知 VM 保护节区: %s" % s["name"])

    md = (capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64) if pe64
          else capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32))
    md.detail = True

    dispatch = []
    pushfq = 0
    stack_mov = 0
    total = 0
    for s in secs:
        if not s["exec"] or not s["rsize"]:
            continue
        code = data[s["raddr"]:s["raddr"] + s["rsize"]]
        for insn in md.disasm(code, s["vaddr"]):
            total += 1
            if total > max_insn:
                break
            m = insn.mnemonic
            if m == "jmp" and len(insn.operands) == 1 and insn.operands[0].type == capstone.x86.X86_OP_MEM:
                mem = insn.operands[0].mem
                if mem.scale == 8:
                    dispatch.append(insn.address)
            elif m in ("pushfq", "pushfd", "popfq", "popfd"):
                pushfq += 1
            elif m == "mov" and len(insn.operands) == 2 and insn.operands[1].type == capstone.x86.X86_OP_MEM:
                if insn.operands[1].mem.base == capstone.x86.X86_REG_RSP:
                    stack_mov += 1
        if total > max_insn:
            break

    print("\n[扫描] 反汇编 %d 条指令（上限 %d）" % (min(total, max_insn), max_insn))
    print("  [1] 带 *8 缩放的间接 jmp（跳转表分发器）: %d 处" % len(dispatch))
    if dispatch:
        buckets = {}
        for a in dispatch:
            buckets[a >> 8] = buckets.get(a >> 8, 0) + 1
        top = sorted(buckets.items(), key=lambda kv: -kv[1])[:5]
        for b, c in top:
            print("      0x%06x 附近 %d 处%s" % (b << 8, c, "  <== 密集，疑似 VM 分发器" if c >= 3 else ""))
        print("      前 8 个地址: %s" % ", ".join("0x%x" % a for a in dispatch[:8]))

    print("  [2] pushf/popf 共 %d 条（VM 常用它们保存虚拟标志位）" % pushfq)
    print("  [3] mov reg,[rsp+imm] 共 %d 条（虚拟寄存器常驻栈上则偏高）" % stack_mov)

    ratio = (stack_mov / float(max(1, min(total, max_insn)))) * 100
    print("\n[结论]")
    score = 0
    if len(dispatch) >= 3:
        score += 2
        print("  [!] 存在多处跳转表分发 — 像手写状态机或 VM")
    if pushfq >= 20:
        score += 1
        print("  [!] pushf/popf 密度高")
    if ratio > 8.0:
        score += 1
        print("  [!] 栈上寄存器搬运占比 %.1f%%（> 8%% 可疑）" % ratio)
    if score == 0:
        print("  没有明显 VM 特征。但要注意：加壳后的程序也长这样，先看 12_unpack/packer_id.py")
    else:
        print("  综合可疑度 %d/4。" % score)
        print("  下一步：找那个分发器的 jmp 表，dump 表里 256/512 个目标地址，")
        print("          再对每个 handler 反汇编 —— 这就是字节码解释器的骨架。")

    print("""
[自研字节码 vs 商业 VM 的区别]
  自研（CTF 常见）：分发器很小、handler 十几个、字节码在 .data/.rdata 里成片出现；
  商业（VMProtect/Themida）：分发器巨大、handler 上千、代码被切片混淆、有反调试。
  自研的解得动，商业的通常只做"绕"，不硬啃。""")


if __name__ == "__main__":
    main()
