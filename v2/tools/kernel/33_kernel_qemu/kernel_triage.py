#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kernel_triage.py — 内核题静态分诊（2.1.0-beta4）。

输入单个文件或题目目录，识别 bzImage/Image/vmlinux、rootfs(cpio/ext)、.ko 模块、
内核 config、启动脚本与源码，汇总保护开关与推荐工具链；不执行目标文件、不联网。
"""
from __future__ import annotations

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kernel_common import (  # noqa: E402
    VERMAGIC_RE, detect_kernel_image, find_flags, inspect_rootfs_bytes, read_limited, write_json,
)

MAX_FILES = 240
TEXT_EXTS = (".sh", ".txt", ".md", ".c", ".h", ".py", ".config", ".conf", ".log", ".cmd")


def _rel(path, root):
    try:
        return os.path.relpath(path, root).replace("\\", "/")
    except ValueError:
        return os.path.basename(path)


def _collect_files(target):
    if os.path.isfile(target):
        return [os.path.abspath(target)]
    out = []
    for cur, dirs, files in os.walk(target):
        # 跳过工作区/产物目录
        dirs[:] = sorted(d for d in dirs if d not in (".git", ".ctfkit", "node_modules", "__pycache__"))
        depth = os.path.relpath(cur, target).count(os.sep)
        if depth >= 4:
            dirs[:] = []
        for f in sorted(files):
            out.append(os.path.abspath(os.path.join(cur, f)))
            if len(out) >= MAX_FILES:
                return out
    return out


def _parse_config(text):
    vals = {}
    for m in re.finditer(r"^(CONFIG_[A-Z0-9_]+)=([^\r\n]+)", text, re.M):
        vals[m.group(1)] = m.group(2).strip().strip('"')
    def is_on(key):
        v = vals.get(key)
        if v is None:
            return None
        return v == "y"
    prot = {
        "kaslr": is_on("CONFIG_RANDOMIZE_BASE"),
        "smep": is_on("CONFIG_X86_SMEP"),
        "smap": is_on("CONFIG_X86_SMAP"),
        "kpti": is_on("CONFIG_PAGE_TABLE_ISOLATION"),
        "stack_canary": is_on("CONFIG_STACKPROTECTOR"),
        "kallsyms": is_on("CONFIG_KALLSYMS"),
        "static_usermodehelper": is_on("CONFIG_STATIC_USERMODEHELPER"),
        "slab_freelist_random": is_on("CONFIG_SLAB_FREELIST_RANDOM"),
        "hardened_usercopy": is_on("CONFIG_HARDENED_USERCOPY"),
    }
    return prot, vals


def _parse_qemu_script(text):
    info = {"kernel": "", "initrd": "", "append": "", "cpu": "", "memory": "", "smp": "", "machine": ""}
    for key, flag in (("kernel", "-kernel"), ("initrd", "-initrd"), ("append", "-append"),
                      ("cpu", "-cpu"), ("memory", "-m"), ("smp", "-smp"), ("machine", "-machine")):
        m = re.search(re.escape(flag) + r"\s+([^\s]+)", text)
        if m:
            val = m.group(1).strip("\"'")
            info[key] = val
    # `-append "console=ttyS0 quiet"` 带空格的情况
    m = re.search(r"-append\s+([\"'])(.*?)\1", text)
    if m:
        info["append"] = m.group(2).strip()
    else:
        m = re.search(r"-append\s+([^\r\n]+)", text)
        if m:
            info["append"] = m.group(1).strip().strip("\"'")
    return info


def _apply_cmdline(prot, cmdline):
    tokens = [t.strip() for t in re.split(r"\s+", cmdline or "") if t.strip()]
    low = {t.lower() for t in tokens}
    if low & {"nokaslr", "kaslr=0", "kaslr=off", "kaslr=false", "kaslr=no"}:
        prot["kaslr"] = False
    if "nosmep" in low:
        prot["smep"] = False
    if "nosmap" in low:
        prot["smap"] = False
    if "pti=off" in low or "nopti" in low or "kpti=off" in low:
        prot["kpti"] = False
    # 仅显式开启的 token 才把 KASLR 改回 on；避免 kaslr=off 先被判 off 又被 startswith("kaslr") 反改 on
    for t in tokens:
        if t.lower() in {"kaslr", "kaslr=on", "kaslr=1", "kaslr=true", "kaslr=yes"}:
            prot["kaslr"] = True
    return tokens


def _pval(v):
    if v is True:
        return "on"
    if v is False:
        return "off"
    return "unknown"


def main():
    ap = argparse.ArgumentParser(description="CTFkit 内核题静态分诊")
    ap.add_argument("--target", required=True, help="内核题目目录或单个文件（bzImage/vmlinux/rootfs/.ko/config/run.sh）")
    ap.add_argument("--max-mb", type=float, default=64, help="单文件最多读取 MB")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    target = os.path.abspath(a.target)
    if not os.path.exists(target):
        out = {"ok": False, "error": f"目标不存在：{target}", "target": target}
        (write_json if a.json else print)(out if a.json else f"[-] {out['error']}")
        return 2

    root = target if os.path.isdir(target) else os.path.dirname(target)
    files = _collect_files(target)
    max_bytes = max(1, int(a.max_mb * 1024 * 1024))
    images, rootfs_list, modules, configs, scripts, sources = [], [], [], [], [], []
    flags, hints, warnings = [], [], []
    seen_flags = set()

    def add_flags(fl):
        for f in fl:
            if f not in seen_flags:
                seen_flags.add(f)
                flags.append(f)

    for path in files:
        name = os.path.basename(path)
        low = name.lower()
        rel = _rel(path, root)
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        if size == 0:
            continue
        try:
            data = read_limited(path, max_bytes)
        except OSError as e:
            warnings.append(f"无法读取 {rel}: {e}")
            continue

        # 1) .ko 内核模块
        if low.endswith(".ko") or low.endswith(".ko.gz") or (data[:4] == b"\x7fELF" and b"vermagic=" in data[:1024 * 1024] and b"Linux version" not in data[:1024 * 1024]):
            vm = VERMAGIC_RE.search(data)
            mod = {
                "path": os.path.abspath(path), "name": name, "size": size,
                "vermagic": vm.group(1).decode("ascii", "replace") if vm else "",
            }
            modules.append(mod)
            continue

        # 2) 内核镜像（先看名字 + 头/ELF，避免 vmlinux 被当成普通 ELF）
        ki = detect_kernel_image(data, path)
        if ki["is_kernel"]:
            images.append({
                "path": os.path.abspath(path), "name": name, "size": size, **ki,
            })
            continue

        # 3) config 文件
        text_head = data[:256 * 1024].decode("utf-8", "replace")
        if ("CONFIG_" in text_head and re.search(r"^CONFIG_[A-Z0-9_]+=", text_head, re.M)
                and (low.startswith("config") or ".config" in low or "config-" in low or low.endswith(".config"))):
            prot, vals = _parse_config(text_head)
            configs.append({"path": os.path.abspath(path), "name": name, "protections": prot,
                            "cmdline_config": vals.get("CONFIG_CMDLINE", "")})
            continue

        # 4) rootfs（cpio / 压缩 cpio / ext 镜像；仅按内容识别，且不走 ELF 路径）
        if data[:4] != b"\x7fELF":
            ri = inspect_rootfs_bytes(data)
            if ri["is_rootfs"]:
                rootfs_list.append({
                    "path": os.path.abspath(path), "name": name, "size": size,
                    "format": ri["format"], "compression": ri["compression"],
                })
                if ri.get("error"):
                    hints.append(f"{name}: {ri['error']}")
                continue
            if ri["compression"] == "zstd" or (ri.get("error") and "zstd" in ri.get("error", "")):
                hints.append(f"{rel}: {ri.get('error') or 'zstd 压缩暂不支持内置解压'}")

        # 5) 启动脚本
        if low.endswith(".sh") or low in ("run", "run.sh", "start.sh", "launch.sh") or "qemu-system" in text_head:
            script_info = _parse_qemu_script(text_head)
            if low.endswith(".sh") or "qemu-system" in text_head or script_info["kernel"]:
                scripts.append({
                    "path": os.path.abspath(path), "name": name, "size": size,
                    "qemu": script_info,
                })
                if low.endswith(".sh") or low.endswith(".py"):
                    pass
                else:
                    pass

        # 6) 源码/文本
        if low.endswith((".c", ".h", ".py", ".sh", ".txt", ".md")):
            sources.append({"path": os.path.abspath(path), "name": name, "size": size})

        # 7) 任意文件轻量 flag 扫描（只在 <=8MB 的读入数据上，避免巨大镜像开销）
        if size <= 8 * 1024 * 1024:
            add_flags(find_flags(data))

    # 也从 config / 脚本解析 cmdline（脚本 -append 已是值）
    cmdline = ""
    script_kernel, script_initrd = "", ""
    for s in scripts:
        q = s.get("qemu") or {}
        if q.get("append") and not cmdline:
            cmdline = q["append"]
        if q.get("kernel") and not script_kernel:
            script_kernel = q["kernel"]
        if q.get("initrd") and not script_initrd:
            script_initrd = q["initrd"]
    if not cmdline:
        for c in configs:
            if c.get("cmdline_config"):
                cmdline = c["cmdline_config"]
                break

    prot = {
        "kaslr": None, "smep": None, "smap": None, "kpti": None,
        "stack_canary": None, "kallsyms": None, "static_usermodehelper": None,
        "slab_freelist_random": None, "hardened_usercopy": None,
    }
    for key in prot:
        seen_v = [c["protections"].get(key) for c in configs if c["protections"].get(key) is not None]
        if seen_v:
            prot[key] = any(seen_v)
    _apply_cmdline(prot, cmdline)

    # 主镜像/主 rootfs 选择：文件名优先 bzImage > Image/vmlinux
    def img_rank(im):
        n = im["name"].lower()
        if im["kind"] == "bzImage" or "bzimage" in n or "vmlinuz" in n:
            return 0
        if im["kind"] == "vmlinux":
            return 1
        return 2

    images.sort(key=lambda x: (img_rank(x), x["name"].lower()))
    def rf_rank(r):
        n = r["name"].lower()
        if n in ("rootfs.cpio", "rootfs.cpio.gz", "initramfs.cpio", "initramfs.cpio.gz", "initrd"):
            return 0
        if "rootfs" in n or "initramfs" in n or "initrd" in n or n.endswith((".cpio", ".cpio.gz", ".cpio.xz", ".cpio.bz2")):
            return 1
        return 2

    rootfs_list.sort(key=lambda x: (rf_rank(x), x["name"].lower()))

    is_kernel = bool(images or rootfs_list or modules or configs or scripts)
    if images and rootfs_list:
        kind = "kernel_bundle"
    elif images:
        kind = "kernel_image"
    elif rootfs_list:
        kind = "rootfs"
    elif modules:
        kind = "module"
    elif configs:
        kind = "config"
    elif scripts:
        kind = "qemu_script"
    else:
        kind = "unknown"

    primary_image = images[0] if images else None
    primary_rootfs = rootfs_list[0] if rootfs_list else None
    version = ""
    for im in images:
        if im.get("version"):
            version = im["version"]
            break
    arch = ""
    for im in images:
        if im.get("arch"):
            arch = im["arch"]
            break

    recommended = []
    def rec(tid):
        if tid not in recommended:
            recommended.append(tid)

    if primary_image:
        rec("kernel_elf_sections")
        rec("kernel_protect_check")
        rec("kernel_exploit_plan")
    if primary_rootfs:
        rec("kernel_rootfs_scan")
    if modules:
        rec("kernel_modinfo")
        rec("kernel_module_syms")
    if primary_image or primary_rootfs or scripts:
        rec("kernel_qemu_env")
        rec("kernel_qemu_launch")
    if is_kernel:
        rec("kernel_exp_template")
    if not is_kernel:
        hints.append("未识别到内核题资产（bzImage/Image/vmlinux、rootfs cpio/ext、.ko、config 或 QEMU 启动脚本）；请确认目标路径是否指向题目目录/内核镜像")

    if not primary_image and (rootfs_list or modules or scripts):
        hints.append("未发现内核镜像（bzImage/Image/vmlinux）；可直接对 rootfs/.ko 做静态分析，或手动用 --kernel 指定镜像生成 QEMU 脚本")
    if primary_rootfs and primary_rootfs.get("compression") == "none" and primary_rootfs.get("format") == "newc_cpio":
        hints.append("rootfs 为未压缩 cpio；QEMU 可直接 -initrd 引导，配合 kernel_rootfs_scan 解包查看 /init 与 /flag")
    if primary_rootfs and primary_rootfs.get("format") == "ext_image":
        hints.append("rootfs 是 ext 磁盘镜像：QEMU 需用 -drive 挂载而不是 -initrd，kernel_qemu_launch 会自动生成对应参数")

    prot_text = "/".join(f"{k.upper()}={_pval(prot[k])}" for k in ("kaslr", "smep", "smap", "kpti"))
    parts = []
    if primary_image:
        parts.append(f"{primary_image['kind']}（{('Linux ' + version) if version else '版本未知'}）")
    if primary_rootfs:
        comp = "" if primary_rootfs["compression"] in ("none", "") else f"{primary_rootfs['compression']}+"
        parts.append(f"{comp}{primary_rootfs['format']} {primary_rootfs['name']}")
    if modules:
        parts.append(f"{len(modules)} 个 .ko")
    if configs:
        parts.append(f"{len(configs)} 个 config")
    if not parts:
        parts.append("未识别内核资产")
    summary = "内核题分诊：" + "，".join(parts) + f"；保护 {prot_text}"
    if flags:
        summary += f"；静态命中 {len(flags)} 个 flag"

    out = {
        "ok": True,
        "target": target,
        "kind": kind,
        "is_kernel": is_kernel,
        "kernel": {
            "image": primary_image["path"] if primary_image else "",
            "image_name": primary_image["name"] if primary_image else "",
            "version": version,
            "arch": arch,
            "kind": primary_image["kind"] if primary_image else "",
        },
        "rootfs": {
            "path": primary_rootfs["path"] if primary_rootfs else "",
            "name": primary_rootfs["name"] if primary_rootfs else "",
            "format": primary_rootfs["format"] if primary_rootfs else "",
            "compression": primary_rootfs["compression"] if primary_rootfs else "",
        },
        "assets": {
            "images": images,
            "rootfs": rootfs_list,
            "modules": modules,
            "configs": configs,
            "scripts": scripts,
            "sources": sources,
        },
        "protections": prot,
        "cmdline": cmdline,
        "script_hints": {"kernel": script_kernel, "initrd": script_initrd},
        "recommended_tools": recommended,
        "flags": flags,
        "summary": summary,
        "hints": hints,
        "warnings": warnings,
    }

    if a.json:
        write_json(out)
    else:
        print("KernelTriage")
        print(f"[+] {summary}")
        if primary_image:
            print(f"[+] 镜像: {primary_image['path']} ({primary_image['kind']}, {arch or '?'})")
        if primary_rootfs:
            print(f"[+] rootfs: {primary_rootfs['path']} ({primary_rootfs['format']}/{primary_rootfs['compression']})")
        for m in modules[:8]:
            print(f"[+] 模块: {m['name']}  vermagic={m['vermagic'] or '?'}")
        for h in hints:
            print(f"[*] {h}")
        if flags:
            print("[+] flag:", ", ".join(flags))
        print("[+] 推荐工具链:", " → ".join(recommended))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        if "--json" in sys.argv:
            write_json({"ok": False, "error": str(e)})
        else:
            print(f"[-] 错误: {e}", file=sys.stderr)
        sys.exit(2)
