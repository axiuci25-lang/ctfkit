#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""objdump_parse.py -- 把 objdump -d 的文本输出整理成"函数表 + 调用关系"。

先产出一份反汇编文本:
    objdump -d -M intel app.exe > dis.txt          (Windows 用 objdump.exe)
    objdump -d app.elf > dis.txt

再整理:
    python objdump_parse.py dis.txt
    python objdump_parse.py dis.txt --calls        # 只看调用关系
"""
import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


import re

FUNC_RE = re.compile(r"^([0-9a-f]+) <([^>]+)>:")
INSN_RE = re.compile(r"^\s+([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*\t?\s*(\S+)\s*(.*)$")
CALL_RE = re.compile(r"call\w*\s+[0-9a-f]+\s+<([^>]+)>|call\w*\s+([0-9a-f]+)")


def main():
    args = _sys.argv[1:]
    if not args:
        print(__doc__)
        return
    path = args[0]
    only_calls = "--calls" in args

    funcs = []          # [(name, addr, insn_count, bytes_sum)]
    cur = None
    calls = {}          # caller -> {callee: 次数}
    for line in open(path, "r", encoding="utf-8", errors="replace"):
        m = FUNC_RE.match(line)
        if m:
            cur = {"addr": m.group(1), "name": m.group(2), "n": 0, "b": 0}
            funcs.append(cur)
            calls.setdefault(cur["name"], {})
            continue
        mi = INSN_RE.match(line)
        if mi and cur is not None:
            cur["n"] += 1
            cur["b"] += len(mi.group(2).split())
            mc = CALL_RE.search(mi.group(3) + " " + mi.group(4))
            if mc:
                tgt = mc.group(1) or ("sub_" + (mc.group(2) or ""))
                calls[cur["name"]][tgt] = calls[cur["name"]].get(tgt, 0) + 1

    print("文件: %s" % path)
    print("函数数: %d   指令总数: %d\n" % (len(funcs), sum(f["n"] for f in funcs)))

    if not only_calls:
        print("%-38s %-10s %6s %8s" % ("函数", "地址", "指令数", "字节数"))
        print("-" * 66)
        for f in sorted(funcs, key=lambda x: -x["n"])[:60]:
            print("%-38s %-10s %6d %8d" % (f["name"][:38], f["addr"], f["n"], f["b"]))
        if len(funcs) > 60:
            print("... (只列指令数最多的 60 个)")
        print()

    print("--- 调用关系(只列有调用的) ---")
    for caller in sorted(calls):
        if not calls[caller]:
            continue
        inner = ", ".join("%s x%d" % (k, v) for k, v in
                          sorted(calls[caller].items(), key=lambda kv: -kv[1])[:8])
        print("%-36s -> %s" % (caller[:36], inner))

    # 被调用次数最多的:通常是核心函数 / 校验函数
    fanin = {}
    for c, d in calls.items():
        for t, n in d.items():
            fanin[t] = fanin.get(t, 0) + n
    top = sorted(fanin.items(), key=lambda kv: -kv[1])[:10]
    if top:
        print("\n--- 被调用最多(通常是公共函数或关键校验) ---")
        for name, n in top:
            print("  %-40s 被调用 %d 次" % (name[:40], n))


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
