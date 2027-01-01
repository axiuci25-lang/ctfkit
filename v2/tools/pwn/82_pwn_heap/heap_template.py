#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""heap_template.py — 生成 Pwn 堆利用 pwntools 骨架 scripts/exp.py（beta3）。

支持 tcache_poison / fastbin_dup / unsorted_leak / uaf / house_of_force / fsop；
模板只包含交互骨架、safe-linking 编解码辅助、版本相关分支与 TODO 占位，
不含真实 libc 偏移/目标地址，不连接也不执行目标；输出的 template 可被 py_compile 通过。
"""
from __future__ import annotations

import argparse
import json
import sys
from string import Template

from heap_common import features_for_version

TECH_LABELS = {
    "tcache_poison": "tcache poisoning",
    "fastbin_dup": "fastbin dup / dup2",
    "unsorted_leak": "unsorted bin 泄露 libc",
    "uaf": "UAF 重叠 chunk",
    "house_of_force": "House of Force",
    "fsop": "FSOP / stdout",
    "largebin_attack": "large bin attack",
}
SUPPORTED = list(TECH_LABELS.keys())

COMMON_HEAD = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTFkit 2.1.0-beta3 生成的堆利用骨架（$technique_label）。
按题目实际菜单编号、chunk 大小、libc 偏移补全 TODO 后再运行。
注意：本模板不包含真实地址；所有 libc.sym/偏移必须用题目提供的 libc.so.6 核对。
"""
from pwn import *
import os

context.log_level = 'info'
context.arch = '$arch'
BIN = './chall'
LIBC_PATH = './libc.so.6'
HOST, PORT = '$host', $port

elf = context.binary = ELF(BIN, checksec=False)
libc = ELF(LIBC_PATH, checksec=False) if os.path.exists(LIBC_PATH) else None

# --- 题目配置（按实际题目修改）---
TECHNIQUE = '$technique'
GLIBC_VERSION = '$libc_version'
SAFE_LINKING = $safe_linking_py  # glibc >= 2.32 默认启用；实机以 libc 文件为准
HOOKS_AVAILABLE = $hooks_py      # glibc < 2.34 才有 __free_hook / __malloc_hook

def start():
    if args.REMOTE:
        return remote(HOST, PORT)
    if args.GDB:
        return gdb.debug(BIN, gdbscript='set follow-fork-mode parent\ncontinue')
    return process(BIN)

def sl(data):
    return p.sendline(data)

def sla(idx, data):
    # 常见菜单：发送编号 + 换行，再发送数据；按题目菜单格式调整
    p.sendlineafter(b'> ', str(idx).encode())
    return p.sendline(data)

def menu(idx):
    return p.sendlineafter(b'> ', str(idx).encode())

def encode_fd(target, fd_addr):
    """safe-linking: PROTECT_PTR(fd_addr, target) = target ^ (fd_addr >> 12)"""
    if not SAFE_LINKING:
        return target
    return target ^ (fd_addr >> 12)

def decode_fd(value, fd_addr):
    if not SAFE_LINKING:
        return value
    return value ^ (fd_addr >> 12)

def leak_libc_base(leaked_main_arena):
    # glibc 2.27+ unsorted bin fd 常为 main_arena + 0x60；用 libc.sym['main_arena'] 交叉校验
    if libc is None:
        raise RuntimeError('请把题目 libc.so.6 放到 LIBC_PATH')
    return leaked_main_arena - libc.sym['main_arena'] - 0x60

def u64le(data):
    return u64(data.ljust(8, b'\x00')[:8])

# ======================= 利用主体 =======================
p = start()

if TECHNIQUE == 'unsorted_leak':
    # TODO: 按题目菜单填 add/edit/free/show 的编号与实际参数
    # 1) add(0x420) 两个大 chunk；4) free(idx0)
    # 5) show(idx0) 读取 fd 前 8 字节
    # leaked = u64le(io.recv(8)); libc_base = leak_libc_base(leaked)
    leaked = u64le(b'\x00' * 8)       # TODO: 替换为真实泄露
    libc_base = 0                         # TODO: leak_libc_base(leaked)
    print('[+] libc_base =', hex(libc_base))
    p.interactive()

elif TECHNIQUE == 'tcache_poison':
    # TODO 1) 额外 free 一个同 size chunk 让目标 size 的 tcache 链存在
    # TODO 2) 通过 UAF/edit 修改 freed chunk 的 fd；glibc>=2.32 用 encode_fd
    fake_chunk = elf.symbols.get('__free_hook', 0)  # TODO: 用 libc_base + libc.sym[...] 替换
    fd_addr = 0  # TODO: freed chunk 的 fd 字段地址（chunk + 0x10）
    encoded = encode_fd(fake_chunk, fd_addr)
    print('[+] encoded fd =', hex(encoded))
    # TODO 3) 两次 malloc 同 size：第一次取回 chunk，第二次返回目标
    # 若 glibc >= 2.29 且需 double free：先 edit 清零 chunk+8 的 tcache key
    if HOOKS_AVAILABLE and libc is not None:
        # TODO 4) malloc 到 __free_hook，写 libc.sym['system']
        # TODO 5) free('/bin/sh\x00')
        pass
    else:
        print('[!] glibc >= 2.34 无 hook，改走 stdout / FSOP（改 TECHNIQUE 为 fsop）')
    p.interactive()

elif TECHNIQUE == 'fastbin_dup':
    # TODO 1) 确保 tcache 已满（7 个同 size chunk）或 glibc < 2.26
    # TODO 2) free(a) -> free(b) -> free(a) 构造 fastbin dup（注意 tcache key）
    # TODO 3) 三次 malloc 拿到重复 chunk，将 fd 覆写为 target-0x10（safe-linking 时 encode_fd）
    target = 0  # TODO: libc.sym['__free_hook']（<2.34）或附近合法 size 位置
    fd_addr = 0  # TODO: chunk 的 fd 字段地址
    print('[+] next fd =', hex(encode_fd(target, fd_addr)))
    p.interactive()

elif TECHNIQUE == 'uaf':
    # TODO 1) free 后仍可 edit/show 的对象
    # TODO 2) 同 size 重新 malloc 制造重叠，用 show 泄 libc/heap，用 edit 改另一对象
    leaked = u64le(b'\x00' * 8)  # TODO
    print('[+] leaked =', hex(leaked))
    p.interactive()

elif TECHNIQUE == 'house_of_force':
    # TODO 1) 溢出/UAF 把 top chunk size 覆盖为 -1（glibc 新版本有检查！）
    # TODO 2) request = target - top_chunk_addr - 0x10；malloc(request) 再 malloc(0x10) 返回 target
    print('[!] House of Force 仅适用于检查宽松的旧 glibc；请先用 heap_triage 确认版本')
    p.interactive()

elif TECHNIQUE == 'fsop':
    # TODO 1) 先 unsorted_leak 或 stdout 泄露取 libc_base
    # TODO 2) 按 glibc 版本选 _IO_wfile_jumps / __exit_funcs / stdout 结构并伪造
    libc_base = 0  # TODO
    print('[!] FSOP 路线需手工构造 FILE/wide_data，请结合目标 libc 反编译补全')
    p.interactive()

elif TECHNIQUE == 'largebin_attack':
    # TODO 1) 分配/释放 0x430+ large chunk 构造 unsorted/large bin 链
    # TODO 2) 通过 UAF/edit 篡改 bk_nextsize 写入目标（glibc 2.30+ 需校验）
    p.interactive()

else:
    print('[!] 未知技术：', TECHNIQUE)
    p.interactive()
'''


def render(technique, libc_version, safe_linking, host, port, arch):
    ver = (libc_version or "").strip()
    feats = features_for_version(ver, safe_linking or "auto")
    sl = feats.get("safe_linking")
    hooks = feats.get("hooks_available")
    # auto/unknown 时：模板按 safe-linking 启用 + hooks 可用占位（并注释版本未知）
    sl_py = "True" if sl is not False else "False"
    hooks_py = "True" if hooks is not False else "False"
    arch_norm = "amd64" if str(arch).lower() in ("amd64", "x86_64", "x64") else ("i386" if str(arch).lower() in ("i386", "x86", "32") else str(arch))
    tpl = Template(COMMON_HEAD).safe_substitute(
        technique=technique, technique_label=TECH_LABELS.get(technique, technique),
        arch=arch_norm, host=str(host).replace("'", "\\'"), port=int(port),
        libc_version=ver or "unknown",
        safe_linking_py=sl_py, hooks_py=hooks_py,
    )
    notes = list(feats.get("notes", []))
    notes.append("模板中所有地址/偏移均为占位（0 或注释 TODO），需按题目实际 libc 与交互格式修改。")
    if technique == "house_of_force" and feats.get("glibc_ge_229"):
        notes.append("当前 libc ≥2.29：House of Force 受 top chunk size 检查限制，优先改用 tcache_poison/fsop。")
    if technique == "tcache_poison" and hooks is False:
        notes.append("当前 libc ≥2.34 已无 __free_hook：请把模板主体换到 fsop 或 stdout 路线。")
    return {
        "ok": True,
        "technique": technique,
        "technique_label": TECH_LABELS.get(technique, technique),
        "libc_version": ver or "unknown",
        "libc": {"version": feats.get("version"), "features": feats},
        "host": host, "port": int(port), "arch": arch_norm,
        "template": tpl,
        "notes": notes,
        "filename_hint": "scripts/exp.py",
    }


def main():
    ap = argparse.ArgumentParser(description="生成 Pwn 堆利用 pwntools 骨架脚本（scripts/exp.py 模板，仅文本）")
    ap.add_argument("--technique", default="tcache_poison", help="利用技术：%s" % "/".join(SUPPORTED))
    ap.add_argument("--host", default="127.0.0.1", help="远端 host（仅写入模板）")
    ap.add_argument("--port", type=int, default=9999, help="远端 port（仅写入模板）")
    ap.add_argument("--arch", default="amd64", help="架构 amd64/i386（默认 amd64）")
    ap.add_argument("--libc-version", default="", help="glibc 版本，如 2.31 / 2.35（空=未知）")
    ap.add_argument("--safe-linking", default="auto", help="auto/on/off")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    tech = (a.technique or "").strip()
    if tech not in SUPPORTED:
        msg = "不支持的 technique：%s（可选：%s）" % (tech, ", ".join(SUPPORTED))
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    if a.port <= 0 or a.port > 65535:
        msg = "port 必须在 1..65535"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    res = render(tech, a.libc_version, a.safe_linking, a.host, a.port, a.arch)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
        return 0
    print(res["template"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
