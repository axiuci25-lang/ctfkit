#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kernel_qemu_env.py — 探测本机 QEMU（qemu-system-x86_64/i386/aarch64）与加速器建议。

只执行 `qemu-system-* --version` 读取版本，不启动任何虚拟机、不联网。
"""
from __future__ import annotations

import argparse
import os
import platform
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kernel_common import find_qemu, qemu_binary_name, write_json  # noqa: E402


def _accel():
    sysname = platform.system()
    if sysname == "Linux":
        ok = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
        return ("kvm" if ok else "tcg"), ok, ("可用 /dev/kvm" if ok else "无 /dev/kvm 或不可读写，回退 TCG（较慢）")
    if sysname == "Darwin":
        return "hvf", True, "macOS 使用 HVF 硬件加速"
    if sysname == "Windows":
        return "whpx", False, "Windows 可尝试 -accel whpx（需启用 Hyper-V/WHPX）；默认由 QEMU 选择 TCG/whpx"
    return "tcg", False, "未知平台，默认 TCG"


def main():
    ap = argparse.ArgumentParser(description="CTFkit QEMU 环境探测")
    ap.add_argument("--qemu", default="", help="手动指定 qemu-system-x86_64 可执行文件路径")
    ap.add_argument("--arch", default="amd64", help="目标架构 amd64/i386/arm64（支持自定义）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    arch_raw = (a.arch or "amd64").strip().lower()
    arch = {"x86_64": "amd64", "x64": "amd64", "x86": "i386", "i686": "i386", "aarch64": "arm64"}.get(arch_raw, arch_raw or "amd64")
    binaries = {}
    for ar in ("amd64", "i386", "arm64"):
        binary, version = find_qemu(ar)
        binaries[ar] = {
            "qemu_binary": binary or qemu_binary_name(ar),
            "available": bool(binary),
            "version": version,
            "command": qemu_binary_name(ar),
        }
    if arch not in binaries:
        # 自定义架构（如 riscv64/mips）：按 qemu-system-<arch> 探测，并写入 binaries 供前端/Plan 展示
        b, v = find_qemu(arch)
        binaries[arch] = {
            "qemu_binary": b or qemu_binary_name(arch),
            "available": bool(b),
            "version": v,
            "command": qemu_binary_name(arch),
        }

    explicit_bin, explicit_ver = ("", "")
    if a.qemu:
        explicit_bin, explicit_ver = find_qemu(arch, a.qemu)
        if not explicit_bin and os.path.isfile(a.qemu):
            explicit_bin, explicit_ver = os.path.abspath(a.qemu), ""

    if explicit_bin:
        primary = {"qemu_binary": explicit_bin, "available": True, "version": explicit_ver}
    else:
        primary = binaries[arch]

    accel, kvm_ok, accel_note = _accel()
    available = bool(primary["available"])
    hints = []
    if not available:
        hints.append(f"未检测到 QEMU（{qemu_binary_name(arch)}）：Windows 可安装 qemu.weilnetz.de 的 QEMU 并加入 PATH，或设置 QEMU_PATH 环境变量")
        hints.append("未安装 QEMU 时仍可用 kernel_qemu_launch 生成 run.sh / launch.json / kernel.gdb，安装后直接运行脚本")
    else:
        hints.append(f"QEMU 已就绪：{primary['qemu_binary']}（{primary['version'] or '版本未知'}）")
    hints.append(f"加速器建议：{accel}（{accel_note}）")

    summary = (
        f"QEMU 环境：{'可用' if available else '未检测到'} · {primary['qemu_binary']}"
        + (f"（{primary['version']}）" if primary["version"] else "")
        + f" · 目标 {arch} · 加速建议 {accel}"
    )
    out = {
        "ok": True,
        "platform": platform.system(),
        "arch": arch,
        "available": available,
        "qemu_binary": primary["qemu_binary"],
        "qemu_version": primary["version"],
        "binaries": binaries,
        "explicit": {"path": a.qemu, "resolved": explicit_bin, "version": explicit_ver} if a.qemu else None,
        "accel": {"recommended": accel, "kvm_available": kvm_ok, "note": accel_note},
        "summary": summary,
        "hints": hints,
    }
    if a.json:
        write_json(out)
    else:
        print("KernelQemuEnv")
        print(f"[+] {summary}")
        for ar, b in binaries.items():
            mark = "✓" if b["available"] else "×"
            print(f"    {mark} {ar}: {b['qemu_binary']} {b['version']}")
        for h in hints:
            print(f"[*] {h}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
