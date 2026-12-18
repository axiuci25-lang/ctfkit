#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""brainfuck.py — Brainfuck 解释器（8 个指令 +,-<>.[], 30000 字节纸带，可带输入/步数上限）（CTFkit · Misc 原创 · 第 20 轮）

Misc 常见「给你一段 ++++++++[>…<-]> 的脑操」：本工具直接跑出输出，支持 --input 给 `,` 喂输入字节、
--max-steps 防止死循环（默认 200 万步，超了标 truncated 并返回已输出的部分）。

用法示例：
    python scripts/misc/brainfuck.py --code "++++++++[>++++++++<-]>+."
    python scripts/misc/brainfuck.py --file prog.bf --input "hi" --json
"""
import argparse
import json
import os
import sys

OPS = set("+-<>.,[]")


def run_bf(code: str, inp: bytes, max_steps: int):
    code = "".join(c for c in code if c in OPS)
    stack, pair = [], {}
    for i, c in enumerate(code):
        if c == "[":
            stack.append(i)
        elif c == "]":
            if not stack:
                raise ValueError("括号不匹配：多余的 ] 在位置 %d" % i)
            j = stack.pop()
            pair[i] = j
            pair[j] = i
    if stack:
        raise ValueError("括号不匹配：未闭合的 [ 在位置 %d" % stack[-1])
    tape = bytearray(30000)
    ptr = ip = steps = 0
    out = bytearray()
    in_pos = 0
    truncated = False
    while ip < len(code):
        if steps >= max_steps:
            truncated = True
            break
        steps += 1
        c = code[ip]
        if c == ">":
            ptr += 1
            if ptr >= len(tape):
                tape.extend(b"\x00" * len(tape))
        elif c == "<":
            ptr -= 1
            if ptr < 0:
                raise ValueError("纸带指针跑到 0 以下（< 太多）")
        elif c == "+":
            tape[ptr] = (tape[ptr] + 1) & 0xFF
        elif c == "-":
            tape[ptr] = (tape[ptr] - 1) & 0xFF
        elif c == ".":
            out.append(tape[ptr])
        elif c == ",":
            tape[ptr] = inp[in_pos] if in_pos < len(inp) else 0
            in_pos += 1
        elif c == "[":
            if tape[ptr] == 0:
                ip = pair[ip]
        elif c == "]":
            if tape[ptr] != 0:
                ip = pair[ip]
        ip += 1
    return bytes(out), steps, truncated


def main():
    ap = argparse.ArgumentParser(description="Brainfuck 解释器（指令 + - < > . , [ ]；自带输入与步数上限）",
                                 epilog="示例: brainfuck.py --code \"++++++++[>++++++++<-]>+.\" --json")
    ap.add_argument("--code", default="", help="Brainfuck 源码字符串")
    ap.add_argument("--file", default="", help="从文件读源码")
    ap.add_argument("--input", default="", help="给 `,` 指令的输入文本")
    ap.add_argument("--max-steps", type=int, default=2000000, help="最大执行步数（默认 200 万，防死循环）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    code = a.code
    if a.file:
        if not os.path.isfile(a.file):
            return fail("文件不存在: %s" % a.file, 2)
        with open(a.file, "rb") as f:
            code = f.read().decode("utf-8", "replace")
    if not code.strip():
        return fail("需要 --code 或 --file", 2)
    if a.max_steps < 1:
        return fail("--max-steps 要 >= 1", 2)
    try:
        out, steps, truncated = run_bf(code, a.input.encode("utf-8"), a.max_steps)
    except ValueError as e:
        return fail("执行失败: %s" % e)
    txt = out.decode("latin-1")
    payload = {"ok": True, "output": txt, "output_hex": out.hex(), "steps": steps, "truncated": truncated}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        print("[Brainfuck] 步数=%d%s 输出 %d 字节" % (steps, "（超步数上限被截断）" if truncated else "", len(out)))
        print(txt)
    return 0


if __name__ == "__main__":
    sys.exit(main())