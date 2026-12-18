#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""seccomp_dump.py — 解析 seccomp-BPF 程序：被比较的 syscall 号、arch 检查、各返回值动作（CTFkit · 内核原创 · 第 16 轮）

内核 pwn 题常加 seccomp 限制可用系统调用（只能 open/read/write 等，禁 execve）：给一份原始 sock_filter 数组二进制
（每 8 字节：code u16, jt u8, jf u8, k u32，小端），本工具按 BPF 指令解码：
  - BPF_LD|W|ABS k=0 → 读取 syscall nr；k=4 → 读取 arch（0xc000003e=x86_64，0x40000003=i386）
  - BPF_JMP|JEQ|K → 记录 「比较 syscall 号 N（名字）/ 比较 arch」
  - BPF_RET|K     → 记录动作（ALLOW 0x7fff0000 / KILL_THREAD 0 / KILL_PROCESS 0x80000000 / ERRNO|e / TRACE / LOG）
输出：指令数、arch 比较值、涉及的 syscall 列表（号+名字+jump 分支）、RET 动作统计，帮你判断哪些 syscall 被放行。

用法示例：
    python scripts/kernel/seccomp_dump.py --file seccomp.bpf
    python scripts/kernel/seccomp_dump.py --file seccomp.bpf --json
"""
import argparse
import json
import os
import struct
import sys

SYSCALLS = {0: "read", 1: "write", 2: "open", 3: "close", 8: "lseek", 9: "mmap", 10: "mprotect", 11: "munmap",
            12: "brk", 13: "rt_sigaction", 14: "rt_sigprocmask", 15: "rt_sigreturn", 16: "ioctl", 17: "pread64",
            18: "pwrite64", 20: "writev", 21: "access", 35: "nanosleep", 39: "getpid", 41: "socket", 42: "connect",
            56: "clone", 57: "fork", 58: "vfork", 59: "execve", 60: "exit", 61: "wait4", 62: "kill", 68: "fcntl",
            72: "fcntl", 79: "getcwd", 80: "chdir", 87: "unlink", 89: "readlink", 101: "ptrace", 102: "getuid",
            105: "setuid", 107: "geteuid", 158: "arch_prctl", 186: "gettid", 202: "futex", 217: "getdents64",
            228: "clock_gettime", 231: "exit_group", 257: "openat", 262: "newfstatat", 273: "set_robust_list",
            293: "pipe2", 302: "prlimit64", 318: "getrandom", 322: "execveat", 332: "statx", 334: "rseq",
            435: "clone3", 439: "faccessat2"}
ARCHES = {0xC000003E: "AUDIT_ARCH_X86_64", 0x40000003: "AUDIT_ARCH_I386", 0xC00000B7: "AUDIT_ARCH_AARCH64"}
RET_CLASSES = [(0x7FFF0000, "ALLOW"), (0x7FFC0000, "LOG"), (0x7FF00000, "TRACE"), (0x7FC00000, "USER_NOTIF"),
               (0x80000000, "KILL_PROCESS"), (0x00000000, "KILL_THREAD"), (0x00030000, "TRAP"), (0x00050000, "ERRNO")]


def ret_action(k: int) -> str:
    for mask, name in RET_CLASSES:
        if (k & 0xFFFF0000) == mask or (mask == 0 and (k & 0xFFFF0000) == 0):
            if name == "ERRNO":
                return "ERRNO(%d)" % (k & 0xFFFF)
            return name
    return "RET(0x%x)" % k


def main():
    ap = argparse.ArgumentParser(description="解析 seccomp-BPF 程序二进制：syscall 比较列表、arch 检查、RET 动作统计",
                                 epilog="示例: seccomp_dump.py --file seccomp.bpf --json")
    ap.add_argument("--file", required=True, help="原始 sock_filter 数组（每 8 字节一条指令，小端）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
    except OSError as e:
        return fail("读取失败: %s" % e)
    if len(data) < 8 or len(data) % 8 != 0:
        return fail("长度 %d 不是 8 的倍数（不是 sock_filter 数组）" % len(data))
    insns = [struct.unpack("<HBBI", data[i:i + 8]) for i in range(0, len(data), 8)]
    loaded, arch_hex, arch_name, syscalls, rets = None, None, None, [], []
    for idx, (code, jt, jf, k) in enumerate(insns):
        cls = code & 0x07
        if code == 0x20:  # LD|W|ABS
            loaded = "nr" if k == 0 else ("arch" if k == 4 else "abs@%d" % k)
        elif cls == 0x05:  # JMP
            op = code & 0xF0
            if op == 0x10 and loaded == "nr":  # JEQ K
                syscalls.append({"insn": idx, "nr": k, "name": SYSCALLS.get(k, "?"), "jt": jt, "jf": jf})
            elif op == 0x10 and loaded == "arch":
                arch_hex, arch_name = "0x%x" % k, ARCHES.get(k, "?")
            elif op == 0x10 and loaded and loaded.startswith("abs@"):
                syscalls.append({"insn": idx, "nr": k, "name": "arg?", "jt": jt, "jf": jf, "note": "比较的是 %s" % loaded})
            loaded = None
        elif code == 0x06:  # RET K
            rets.append({"insn": idx, "k": "0x%x" % k, "action": ret_action(k)})
            loaded = None
        elif cls == 0x00 and code != 0x20:
            pass
        else:
            loaded = None
    actions = {}
    for r in rets:
        actions[r["action"]] = actions.get(r["action"], 0) + 1
    log = ["[seccomp] 指令 %d 条 | arch 检查: %s %s | syscall 比较 %d 条 | RET %d 条 %s" % (
        len(insns), arch_hex or "-", arch_name or "", len(syscalls), len(rets), actions)]
    for s in syscalls[:60]:
        log.append("  #%-3d syscall %-4s %-12s (jt=%d jf=%d)%s" % (s["insn"], s["nr"], s["name"], s["jt"], s["jf"], ("  " + s["note"]) if s.get("note") else ""))
    for r in rets[:20]:
        log.append("  #%-3d RET %s → %s" % (r["insn"], r["k"], r["action"]))
    if not syscalls and not rets:
        log.append("  （没解析到 JEQ/RET；确认是原始 sock_filter 小端二进制，不是文本反汇编）")
    payload = {"ok": True, "insn_count": len(insns), "arch": arch_hex, "arch_name": arch_name,
               "syscalls": syscalls[:80], "rets": rets[:30], "actions": actions}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())