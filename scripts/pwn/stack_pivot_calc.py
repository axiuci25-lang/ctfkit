#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""stack_pivot_calc.py — 栈迁移（stack pivot）布局计算（CTFkit · pwn 原创）

给定 leave;ret / xchg rsp,rax / pop rsp 三类常见迁移 gadget、目标可写地址（如 .bss）
与返回地址偏移，计算迁移后的栈布局：新 rbp/rsp 位置、fake stack 中每个 8 字节槽放什么、
payload 需要多少字节、以及第二次 leave;ret 的落点。
纯计算，不执行二进制。
"""
import argparse
import json
import sys


def calc(offset, bss, mode, slots=6):
    """mode: leave（leave;ret）/ xchg（xchg rsp,rax）/ poprsp（pop rsp;ret）"""
    if offset < 0 or offset > 0x10000:
        raise ValueError("--offset 需在 0..0x10000")
    if bss <= 0:
        raise ValueError("--bss 必须是正地址")
    W = 8
    layout = []
    # 新栈从 bss 开始：leave;ret 会先 mov rsp,rbp; pop rbp; ret
    if mode == "leave":
        rbp_new = bss
        rsp_after_leave = bss + W          # pop rbp 后 rsp 指向 bss+8，ret 取 [bss+8]
        first_ret_slot = bss + W
        layout = [
            {"slot": "bss+0x0", "value": "fake rbp（通常填 0 或再次 leave 的目标）", "note": "leave 里 pop rbp 取这里"},
            {"slot": "bss+0x8", "value": "ROP 第一跳（如 pop rdi; ret）", "note": "ret 从这里取"},
        ]
        for i in range(2, slots):
            layout.append({"slot": "bss+0x%x" % (i * W), "value": "ROP 参数/下一跳", "note": "链后续槽位"})
        need = offset + 2 * W  # 覆盖到 rbp(8) + 返回地址(8)
    elif mode == "xchg":
        rbp_new = None
        rsp_after_leave = bss
        first_ret_slot = bss
        layout = [{"slot": "bss+0x0", "value": "ROP 第一跳", "note": "xchg rsp,rax 后 rsp=rax 指向这里"}]
        for i in range(1, slots):
            layout.append({"slot": "bss+0x%x" % (i * W), "value": "ROP 参数/下一跳", "note": "链后续槽位"})
        need = offset + 2 * W
    else:  # pop rsp
        rbp_new = None
        rsp_after_leave = bss
        first_ret_slot = bss
        layout = [{"slot": "bss+0x0", "value": "ROP 第一跳（pop rsp 弹出的值即新 rsp）", "note": "注意 pop rsp;ret 会再 ret 一次"}]
        for i in range(1, slots):
            layout.append({"slot": "bss+0x%x" % (i * W), "value": "ROP 参数/下一跳", "note": "链后续槽位"})
        need = offset + 2 * W

    return {
        "ok": True, "mode": mode, "offset": offset, "bss": "0x%x" % bss,
        "word": W, "rbp_after_pivot": ("0x%x" % rbp_new) if rbp_new is not None else None,
        "rsp_after_pivot": "0x%x" % rsp_after_leave,
        "first_ret_slot": "0x%x" % first_ret_slot,
        "payload_min_bytes": need,
        "layout": layout,
        "second_leave_ret_lands_at": "0x%x" % first_ret_slot,
        "verdict": "plannable",
        "tips": [
            "先确认可写地址（.bss/.data）并知道其绝对地址（PIE 需要先泄露基址）",
            "主函数返回前有 leave;ret 才能用 leave 迁移；否则找 xchg rsp,rax / pop rsp",
            "迁移后栈上要留足 ROP 槽位，注意 16 字节对齐（必要时插 ret）",
        ],
    }


def main():
    ap = argparse.ArgumentParser(description="栈迁移布局计算（leave;ret / xchg rsp,rax / pop rsp）")
    ap.add_argument("--offset", type=int, required=True, help="溢出到返回地址的偏移（字节）")
    ap.add_argument("--bss", required=True, help="可写目标地址（hex，如 0x404800）")
    ap.add_argument("--mode", choices=["leave", "xchg", "poprsp"], default="leave")
    ap.add_argument("--slots", type=int, default=6, help="fake stack 槽位数（默认 6）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        bss = int(a.bss, 16) if a.bss.lower().startswith("0x") else int(a.bss, 0)
        if a.slots < 1 or a.slots > 64:
            raise ValueError("--slots 范围 1..64")
        r = calc(a.offset, bss, a.mode, a.slots)
    except (ValueError, TypeError) as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[stack_pivot_calc] mode=%s offset=%d bss=%s" % (r["mode"], r["offset"], r["bss"]))
        print("  迁移后 rsp=%s，第一跳取自 %s，payload 至少 %d 字节" %
              (r["rsp_after_pivot"], r["first_ret_slot"], r["payload_min_bytes"]))
        for it in r["layout"]:
            print("  %-10s %s   (%s)" % (it["slot"], it["value"], it["note"]))
        for t in r["tips"]:
            print("  tip: %s" % t)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)