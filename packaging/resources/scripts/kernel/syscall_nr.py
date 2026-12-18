#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""syscall_nr.py — x86_64 Linux 系统调用号 ↔ 名字 双向查询（CTFkit · 内核 kernel 原创 · 第 17 轮）

seccomp 里看到一串被比较的 syscall 号（如 59 / 257 / 322）、或写 shellcode / SROP 要查号（execve=59、openat=257、rt_sigreturn=15）：
--nr 59 → execve；--name openat → 257；--nr 0x3b → 59/execve；--list 列常用表。

用法示例：
    python scripts/kernel/syscall_nr.py --nr 59
    python scripts/kernel/syscall_nr.py --name openat --json
"""
import argparse
import json
import sys

SYSCALLS = {
    0: "read", 1: "write", 2: "open", 3: "close", 4: "stat", 5: "fstat", 6: "lstat", 7: "poll", 8: "lseek",
    9: "mmap", 10: "mprotect", 11: "munmap", 12: "brk", 13: "rt_sigaction", 14: "rt_sigprocmask", 15: "rt_sigreturn",
    16: "ioctl", 17: "pread64", 18: "pwrite64", 19: "readv", 20: "writev", 21: "access", 22: "pipe", 23: "select",
    24: "sched_yield", 25: "mremap", 26: "msync", 27: "mincore", 28: "madvise", 32: "dup", 33: "dup2", 34: "pause",
    35: "nanosleep", 38: "setitimer", 39: "getpid", 41: "socket", 42: "connect", 43: "accept", 44: "sendto",
    45: "recvfrom", 47: "recvmsg", 48: "shutdown", 49: "bind", 50: "listen", 51: "getsockname", 54: "setsockopt",
    55: "getsockopt", 56: "clone", 57: "fork", 58: "vfork", 59: "execve", 60: "exit", 61: "wait4", 62: "kill",
    63: "uname", 72: "fcntl", 73: "flock", 74: "fsync", 75: "fdatasync", 78: "getdents", 79: "getcwd", 80: "chdir",
    81: "fchdir", 82: "rename", 83: "mkdir", 84: "rmdir", 85: "creat", 86: "link", 87: "unlink", 88: "symlink",
    89: "readlink", 90: "chmod", 91: "fchmod", 92: "chown", 95: "umask", 97: "getrlimit", 99: "sysinfo",
    101: "ptrace", 102: "getuid", 103: "syslog", 104: "getgid", 105: "setuid", 106: "setgid", 107: "geteuid",
    108: "getegid", 109: "setpgid", 110: "getppid", 111: "getpgrp", 112: "setsid", 125: "capget", 126: "capset",
    131: "sigaltstack", 133: "mknod", 137: "statfs", 157: "prctl", 158: "arch_prctl", 165: "mount", 166: "umount2",
    186: "gettid", 200: "tkill", 201: "time", 202: "futex", 203: "sched_setaffinity", 204: "sched_getaffinity",
    217: "getdents64", 218: "set_tid_address", 219: "restart_syscall", 228: "clock_gettime", 229: "clock_getres",
    230: "clock_nanosleep", 231: "exit_group", 232: "epoll_wait", 233: "epoll_ctl", 234: "tgkill", 253: "inotify_init",
    257: "openat", 258: "mkdirat", 259: "mknodat", 262: "newfstatat", 263: "unlinkat", 264: "renameat",
    267: "readlinkat", 268: "fchmodat", 270: "pselect6", 271: "ppoll", 273: "set_robust_list", 274: "get_robust_list",
    278: "getrandom_noop", 281: "epoll_pwait", 284: "eventfd", 288: "accept4", 290: "eventfd2", 291: "epoll_create1",
    292: "dup3", 293: "pipe2", 295: "preadv", 296: "pwritev", 302: "prlimit64", 306: "syncfs", 316: "renameat2",
    318: "getrandom", 319: "memfd_create", 322: "execveat", 326: "copy_file_range", 327: "preadv2", 328: "pwritev2",
    332: "statx", 334: "rseq", 435: "clone3", 436: "close_range", 437: "openat2", 439: "faccessat2", 450: "set_mempolicy_home_node",
}
NAME_TO_NR = {v: k for k, v in SYSCALLS.items() if v != "getrandom_noop"}


def main():
    ap = argparse.ArgumentParser(description="x86_64 Linux 系统调用号 ↔ 名字 双向查询（--nr / --name / --list）",
                                 epilog="示例: syscall_nr.py --nr 59 --json")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--nr", help="系统调用号（十进制或 0x 十六进制）")
    g.add_argument("--name", help="系统调用名（如 execve / openat）")
    g.add_argument("--list", action="store_true", help="列出整张表")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if a.list:
        log = ["[syscall x86_64] 共 %d 条" % len(SYSCALLS)] + ["  %3d  %s" % (k, v) for k, v in sorted(SYSCALLS.items())]
        payload = {"ok": True, "count": len(SYSCALLS), "table": {str(k): v for k, v in sorted(SYSCALLS.items())}}
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
        return 0
    if a.nr is not None:
        try:
            n = int(a.nr, 0)
        except ValueError:
            return fail("--nr 要是数字（十进制或 0x 十六进制）", 2)
        name = SYSCALLS.get(n)
        if not name:
            return fail("x86_64 syscall 号 %d 不在内置表里（表外/新增/或非 x86_64 ABI）" % n)
        log = ["[syscall] %d (0x%x) → %s" % (n, n, name)]
        payload = {"ok": True, "nr": n, "name": name, "hex": "0x%x" % n}
    else:
        nm = a.name.strip()
        n = NAME_TO_NR.get(nm)
        if n is None:
            return fail("没找到 syscall 名 %r（--list 看全部；名字要小写下划线风格）" % nm)
        log = ["[syscall] %s → %d (0x%x)" % (nm, n, n)]
        payload = {"ok": True, "nr": n, "name": nm, "hex": "0x%x" % n}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())