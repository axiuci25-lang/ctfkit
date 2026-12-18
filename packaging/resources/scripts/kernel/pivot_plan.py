#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pivot_plan.py — 内核栈迁移（stack pivot）规划：把 rsp 转到用户态 fake stack 的偏移布局（CTFkit · 内核原创 · 第 20 轮）

内核 ROP 劫持控制流后第一件事是把栈迁到自己准备的 fake stack（通常在用户态 mmap 的可读写地址，SMAP 关或走内核可写数据也行）。
不同 pivot gadget 对寄存器/内存布局要求不同：本工具按 --gadget 给出「进 gadget 前要满足什么 + fake stack 上每个 qword 放什么」，
直接对照着写 ROP 构造脚本，不再算错偏移。

用法示例：
    python scripts/kernel/pivot_plan.py --gadget leave-ret --buf 0x601000 --chain-length 4
    python scripts/kernel/pivot_plan.py --gadget xchg-rsp-rax --buf 0x601000 --json
"""
import argparse
import json
import sys

GADGETS = {
    "leave-ret": {
        "asm": "leave ; ret  (mov rsp, rbp ; pop rbp ; ret)",
        "need": "进入 gadget 前必须让 rbp = buf（fake stack 起始地址）；常见先用 pop rdi; pop rbp; ret 之类设置",
        "before": ["rbp = buf（fake stack 起始）"],
        "consumes_first": "pop rbp 会吃掉 [buf+0x00] 作为新 rbp（填 junk 即可）",
    },
    "xchg-rsp-rax": {
        "asm": "xchg rsp, rax ; ret",
        "need": "进入 gadget 前 rax = buf",
        "before": ["rax = buf（fake stack 起始）"],
        "consumes_first": "没有额外 pop：ret 直接取 [buf+0x00] 作为第一个 gadget",
    },
    "push-rdx-pop-rsp": {
        "asm": "push rdx ; pop rsp ; ret",
        "need": "进入 gadget 前 rdx = buf",
        "before": ["rdx = buf（fake stack 起始）"],
        "consumes_first": "没有额外 pop：ret 直接取 [buf+0x00] 作为第一个 gadget",
    },
    "mov-rsp-rdx": {
        "asm": "mov rsp, rdx ; ret（或 mov esp, edx 变体）",
        "need": "进入 gadget 前 rdx = buf",
        "before": ["rdx = buf（fake stack 起始）"],
        "consumes_first": "没有额外 pop：ret 直接取 [buf+0x00] 作为第一个 gadget",
    },
}


def main():
    ap = argparse.ArgumentParser(description="内核栈迁移规划：按 pivot gadget 给出 fake stack 偏移布局（每个 qword 放什么）",
                                 epilog="示例: pivot_plan.py --gadget leave-ret --buf 0x601000 --chain-length 4 --json")
    ap.add_argument("--gadget", required=True, choices=sorted(GADGETS.keys()))
    ap.add_argument("--buf", required=True, help="fake stack 地址（十六进制，如 0x601000）")
    ap.add_argument("--chain-length", type=int, default=4, help="迁移后 ROP 链长度（qword 数，默认 4）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        buf = int(a.buf, 16)
    except ValueError:
        return fail("--buf 要是十六进制地址（0x…）")
    if buf & 7:
        return fail("--buf 必须 8 字节对齐（ret 取 qword）")
    g = GADGETS[a.gadget]
    clen = max(1, a.chain_length)
    layout = []
    if a.gadget == "leave-ret":
        layout.append({"offset": "buf+0x00", "what": "junk 新 rbp（被 pop rbp 吃掉）", "example": "0x0"})
        base = 8
    else:
        base = 0
    for i in range(clen):
        layout.append({"offset": "buf+0x%02x" % (base + 8 * i),
                       "what": ("chain[0]：迁移后第一个 ROP gadget" if i == 0 else "chain[%d]：ROP 链第 %d 个 qword（gadget / 参数 / 数据）" % (i, i + 1)),
                       "example": "<0x%x>" % (buf + base + 8 * i)})
    total = base + 8 * clen
    steps = [
        "1) 先在用户态 mmap 一块 RW 内存并写入 fake stack（按下面 layout，从 buf 起逐 qword 填）",
        "2) 触发劫持时让控制流先到 pivot gadget：%s" % g["asm"],
        "3) 进 gadget 前满足：%s" % g["need"],
        "4) gadget 执行完 rsp = buf%s，ret 开始从 fake stack 取 gadget → ROP 链开跑" % (" + 0x%x" % base if base else ""),
        "5) 链尾通常放 swapgs_restore_regs_and_return_to_usermode + iretq 帧（KPTI 开时），或 commit_creds 后返回用户态",
    ]
    log = ["[栈迁移规划] gadget=%s  buf=0x%x  chain=%d qword  fake stack 需要 %d 字节" % (a.gadget, buf, clen, total)]
    log.append("  asm: " + g["asm"])
    for s in steps:
        log.append("  " + s)
    for it in layout:
        log.append("    %-12s %s" % (it["offset"], it["what"]))
    payload = {"ok": True, "gadget": a.gadget, "asm": g["asm"], "buf": "0x%x" % buf, "chain_length": clen,
               "layout": layout, "total_bytes": total, "steps": steps, "consumes_first": g["consumes_first"], "need": g["need"]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())