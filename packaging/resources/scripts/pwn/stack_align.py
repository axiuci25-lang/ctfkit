#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""stack_align.py — ROP 栈对齐判断：偏移填到 ret 槽后要不要在链头加一个 ret（movaps 崩溃克星）（CTFkit · Pwn 原创 · 第 20 轮）

x86-64 SysV ABI：call 后进函数时 rsp ≡ 8 (mod 16)。你的链从 `ret` 到第一个 gadget（如 pop rdi; ret）开始：
  rsp_at_ret_slot = R0 + offset（ret 刚弹出，指向链的第一个 qword）
  R0 ≡ 8 (mod 16) → rsp 在第一个 gadget 首条指令时 ≡ (8 + offset) mod 16
pop rdi; ret 弹一个参数再 ret（+16 字节）才进目标函数 → 目标函数入口 rsp ≡ (8 + offset) mod 16。
要求目标函数入口 rsp ≡ 8 (mod 16)（像被 call 进来一样）→ 需要 offset ≡ 0 (mod 16)？反过来：offset ≡ 8 时在链头插入一个单独的 `ret`。
本工具按 --offset 直接给结论和链头前缀。

用法示例：
    python scripts/pwn/stack_align.py --offset 40
    python scripts/pwn/stack_align.py --offset 0x30 --json
"""
import argparse
import json
import sys


def main():
    ap = argparse.ArgumentParser(description="ROP 栈对齐：按偏移判断链头要不要加 ret gadget（避免 system 里 movaps 崩）",
                                 epilog="示例: stack_align.py --offset 0x28 --json")
    ap.add_argument("--offset", required=True, help="buffer 起点到 return address 槽的字节数（如 0x28 / 40）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        off = int(a.offset, 0)
    except ValueError:
        return fail("--offset 要是整数（十进制或 0x）")
    if off < 0 or off > 0x100000:
        return fail("--offset 超出合理范围")
    slot_aligned = (off % 8 == 0)
    rsp_mod = off % 16  # 第一个 gadget 开始执行时 rsp 的低 4 位
    if not slot_aligned:
        warn = "offset 不是 8 的倍数：return address 槽在栈上一定 8 字节对齐，说明 offset 算错了（buffer 大小 + saved rbp 要合计成 8 的倍数）"
        payload = {"ok": True, "offset": off, "slot_aligned": False, "need_pad_ret": None, "warning": warn}
        print(json.dumps(payload, ensure_ascii=False) if a.json else "[!] " + warn)
        return 0
    need = (rsp_mod == 0)
    if need:
        why = "offset=%d（0x%x）：第一个 gadget 开始时 rsp ≡ %d (mod 16)，pop rdi; ret（+16 字节）后目标函数入口 rsp ≡ 8? 不：≡ %d (mod 16) —— 目标函数入口应为 8，当前是 0 → 链头必须先垫一个单独的 `ret` gadget（+8）把它掰回 8" % (off, off, rsp_mod, (rsp_mod + 16) % 16)
        prefix = ["ret（对齐垫片）", "pop rdi; ret", "参数", "目标函数"]
    else:
        why = "offset=%d（0x%x）：pop rdi; ret（+16 字节）后目标函数入口 rsp ≡ %d (mod 16) = 8 ✓ 不需要额外对齐" % (off, off, (rsp_mod + 16) % 16)
        prefix = ["pop rdi; ret", "参数", "目标函数"]
    log = ["[栈对齐] offset=%d (0x%x) → rsp%%16=%d → %s" % (off, off, rsp_mod, "需要加 ret" if need else "不需要加 ret")]
    log.append("  " + why)
    log.append("  链头: " + " → ".join(prefix))
    payload = {"ok": True, "offset": off, "offset_mod16": rsp_mod, "slot_aligned": True, "need_pad_ret": need,
               "chain_prefix": prefix, "explanation": why}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())