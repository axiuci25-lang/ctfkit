#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kernel_common.py — 2.1.0-beta4 内核 QEMU 工具共用函数（仅标准库）。

覆盖：限长读取、flag 候选提取、gzip/bzip2/xz 解压、newc cpio 解析、
内核镜像/rootfs 识别、QEMU 查找与版本读取。不联网、不执行目标文件。
"""
from __future__ import annotations

import bz2
import gzip
import lzma
import os
import platform
import re
import shutil
import subprocess

# 与 Reverse/Pwn 工具一致的常见 flag 形态 + 宽松兜底
FLAG_RE = re.compile(
    rb"(?<![A-Za-z0-9_])(?:flag|ctf|ctfshow|nssctf|dasctf|moectf|xyctf|iscc|hfctf|actf|"
    rb"gwht|syc|picoctf|htb|rctf|suctf|bjd|cis|qwb|wdb|n1ctf|starctf|xctf|bugku|"
    rb"hgame|newstar|nctf|gkctf|de1ctf|0ctf|tctf|hitb|seccon|asis|defcon|google)\{[^{}\r\n]{2,200}\}",
    re.I,
)
GENERIC_FLAG_RE = re.compile(rb"(?<![A-Za-z0-9_/.:-])([A-Za-z0-9_]{2,24})\{([^{}\r\n]{4,160})\}")
FLAG_NOISE_PREFIXES = {
    "res", "user", "uid", "godot", "http", "https", "ftp", "file", "zip", "pck",
    "gd", "script", "node", "path", "scene", "project", "main", "json", "xml",
    "kernel", "linux", "init", "dev", "sys", "proc", "tmp", "bin", "sbin",
}

CPIO_MAGICS = (b"070701", b"070702")
KERNEL_VERSION_RE = re.compile(rb"Linux version ([0-9][A-Za-z0-9._+~-]{1,48})")
VERMAGIC_RE = re.compile(rb"vermagic=([^\x00\r\n]{1,160})")


def read_limited(path, max_bytes=64 * 1024 * 1024):
    with open(path, "rb") as f:
        return f.read(int(max_bytes))


def find_flags(data):
    """从 bytes 中提取去重后的 flag 候选（保持出现顺序）。"""
    if not data:
        return []
    out = []
    seen = set()

    def add(s):
        if s not in seen:
            seen.add(s)
            out.append(s)

    for m in FLAG_RE.finditer(data):
        add(m.group(0).decode("ascii", "replace"))
    for m in GENERIC_FLAG_RE.finditer(data):
        prefix = m.group(1).decode("ascii", "replace")
        if prefix.lower() in FLAG_NOISE_PREFIXES or prefix.lower().startswith("res"):
            continue
        body = m.group(2)
        if b"_" in body or b"-" in body or prefix.lower() in ("flag", "ctf"):
            add(m.group(0).decode("utf-8", "replace"))
    return out


def decompress_auto(data):
    """按魔数解压 gzip/bzip2/xz。返回 (bytes|None, compression_name, error|None)。"""
    try:
        if data[:2] == b"\x1f\x8b":
            return gzip.decompress(data), "gzip", None
        if data[:3] == b"BZh":
            return bz2.decompress(data), "bzip2", None
        if data[:6] == b"\xfd7zXZ\x00":
            return lzma.decompress(data), "xz", None
        if data[:4] == b"\x28\xb5\x2f\xfd":
            return None, "zstd", "zstd 压缩暂不支持内置解压，请先执行 zstd -d 后再传入"
    except Exception as e:  # noqa: BLE001
        return None, "unknown", f"解压失败：{e}"
    return data, "none", None


def _align4(n):
    return (n + 3) & ~3


def safe_rel_path(name):
    """把 cpio 成员名规范为安全相对路径；发现越界/绝对路径返回 None。"""
    raw = name.replace("\\", "/").strip("\x00")
    if not raw:
        return None
    # 绝对路径（/etc/evil、\evil）与 Windows 盘符路径（C:/evil）一律拒绝，不做静默去根处理
    if raw.startswith("/") or (len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha()):
        return None
    parts = []
    for seg in raw.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            return None
        parts.append(seg)
    if not parts:
        return None
    return "/".join(parts)


def parse_cpio_newc(data, max_entries=5000):
    """解析 newc/crc cpio。返回 (entries, error|None, truncated)。

    entries: [{name, path, mode, type, size, uid, gid, data}]；type = file/dir/symlink/other。
    """
    entries = []
    off = 0
    n = len(data)
    if not any(data.startswith(m) for m in CPIO_MAGICS):
        return entries, "不是 newc cpio（缺少 070701/070702 魔数）", False
    while off + 110 <= n:
        if not any(data[off:off + 6] == m for m in CPIO_MAGICS):
            return entries, f"cpio 偏移 {off} 处魔数损坏", False
        try:
            mode = int(data[off + 14:off + 22], 16)
            uid = int(data[off + 22:off + 30], 16)
            gid = int(data[off + 30:off + 38], 16)
            filesize = int(data[off + 54:off + 62], 16)
            namesize = int(data[off + 94:off + 102], 16)
        except ValueError:
            return entries, f"cpio 偏移 {off} 处头部字段非法", False
        if namesize <= 0 or namesize > 65536 or filesize > n:
            return entries, f"cpio 偏移 {off} 处 namesize/filesize 非法", False
        name_start = off + 110
        name_end = name_start + namesize
        if name_end > n:
            return entries, "cpio 头部越界", False
        raw_name = data[name_start:name_end].split(b"\x00", 1)[0].decode("utf-8", "replace")
        # newc 对齐：header(110) + name 一起按 4 字节对齐后再跟数据
        data_start = off + _align4(110 + namesize)
        data_end = data_start + filesize
        if data_end > n:
            return entries, f"cpio 成员 {raw_name} 数据越界", False
        payload = data[data_start:data_end]
        off = data_start + _align4(filesize)
        if raw_name == "TRAILER!!!":
            break
        if len(entries) >= max_entries:
            return entries, None, True
        kind_bits = mode & 0o170000
        if kind_bits == 0o040000:
            kind = "dir"
        elif kind_bits == 0o100000:
            kind = "file"
        elif kind_bits == 0o120000:
            kind = "symlink"
        else:
            kind = "other"
        entries.append({
            "name": raw_name,
            "path": safe_rel_path(raw_name),
            "mode": mode,
            "type": kind,
            "size": filesize,
            "uid": uid,
            "gid": gid,
            "data": payload if kind == "file" else b"",
        })
    return entries, None, False


def looks_like_cpio(data):
    return any(data[:6] == m for m in CPIO_MAGICS)


def inspect_rootfs_bytes(data):
    """识别 rootfs 容器：支持裸 newc cpio、gzip/bzip2/xz 压缩的 cpio、ext2/3/4 镜像。"""
    info = {"is_rootfs": False, "format": "", "compression": "none", "error": None}
    if not data:
        return info
    head = data[:4096]
    if looks_like_cpio(head):
        info.update(is_rootfs=True, format="newc_cpio")
        return info
    # ext2/3/4 超级块魔数 0xEF53 位于 1080
    if len(data) >= 1082 and data[1080:1082] == b"\x53\xef":
        info.update(is_rootfs=True, format="ext_image")
        return info
    raw, comp, err = decompress_auto(data)
    if comp != "none":
        if err:
            info["error"] = err
            info["compression"] = comp
            return info
        if raw and looks_like_cpio(raw[:4096]):
            info.update(is_rootfs=True, format="newc_cpio", compression=comp)
            return info
        if raw and len(raw) >= 1082 and raw[1080:1082] == b"\x53\xef":
            info.update(is_rootfs=True, format="ext_image", compression=comp)
            return info
        info["compression"] = comp
        info["error"] = f"{comp} 解压后不是 cpio/ext 镜像"
    return info


def detect_kernel_image(data, filename=""):
    """识别 bzImage / ARM64 Image / vmlinux ELF。返回 dict（不含 path）。"""
    name = os.path.basename(filename).lower()
    out = {"is_kernel": False, "kind": "", "arch": "", "version": ""}
    if not data:
        return out
    # x86 bzImage：0x202 处 "HdrS"
    if len(data) > 0x206 and data[0x202:0x206] == b"HdrS":
        out.update(is_kernel=True, kind="bzImage", arch="amd64")
        m = KERNEL_VERSION_RE.search(data[:4 * 1024 * 1024])
        if m:
            out["version"] = m.group(1).decode("ascii", "replace")
        return out
    # ARM64 Image：0x38 处 "ARM\x64"
    if len(data) > 0x40 and data[0x38:0x3c] == b"ARM\x64":
        out.update(is_kernel=True, kind="arm64_Image", arch="arm64")
        m = KERNEL_VERSION_RE.search(data[:4 * 1024 * 1024])
        if m:
            out["version"] = m.group(1).decode("ascii", "replace")
        return out
    # ELF vmlinux（排除 .ko 模块）
    if data[:4] == b"\x7fELF" and not name.endswith(".ko"):
        e_machine = int.from_bytes(data[18:20], "little") if len(data) >= 20 else 0
        has_ver = KERNEL_VERSION_RE.search(data[:16 * 1024 * 1024]) is not None
        is_vmlinux_name = name in ("vmlinux", "vmlinux.elf") or name.startswith("vmlinux-") or name.startswith("vmlinux_")
        # 模块通常含 vermagic= 且不含 Linux version banner
        if (has_ver or is_vmlinux_name) and b"vermagic=" not in data[:512 * 1024]:
            arch = {62: "amd64", 3: "i386", 183: "arm64"}.get(e_machine, "")
            out.update(is_kernel=True, kind="vmlinux", arch=arch)
            m = KERNEL_VERSION_RE.search(data[:16 * 1024 * 1024])
            if m:
                out["version"] = m.group(1).decode("ascii", "replace")
            return out
    # 其他裸内核镜像：仅当文件名明确且带 Linux version banner
    if name in ("image", "kernel", "bzimage", "vmlinuz") or name.startswith("bzimage"):
        m = KERNEL_VERSION_RE.search(data[:8 * 1024 * 1024])
        if m or name.startswith("bzimage") or name == "bzimage":
            out.update(is_kernel=True, kind="raw_image", arch="arm64" if name == "image" else "amd64")
            if m:
                out["version"] = m.group(1).decode("ascii", "replace")
    return out


def qemu_binary_name(arch="amd64"):
    """把目标架构映射到 QEMU 可执行文件名；自定义架构（如 riscv64/mips）按 ``qemu-system-<arch>`` 生成。"""
    raw = (arch or "amd64").strip().lower()
    qemu_arch = {
        "amd64": "x86_64", "x86_64": "x86_64", "x64": "x86_64",
        "i386": "i386", "x86": "i386", "i686": "i386",
        "arm64": "aarch64", "aarch64": "aarch64",
    }.get(raw, raw)
    if not re.fullmatch(r"[a-z0-9_]+", qemu_arch or ""):
        qemu_arch = "x86_64"
    name = f"qemu-system-{qemu_arch}"
    return name + ".exe" if platform.system() == "Windows" else name


def qemu_version(binary):
    """读取 qemu --version 首行；失败返回空串。"""
    if not binary:
        return ""
    try:
        p = subprocess.run([binary, "--version"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=6)
        line = (p.stdout or p.stderr or "").strip().splitlines()
        return line[0].strip() if line else ""
    except Exception:  # noqa: BLE001
        return ""


def find_qemu(arch="amd64", explicit=""):
    """按显式路径 → 环境变量 QEMU_PATH → PATH → Windows 常见安装目录查找 QEMU。"""
    exe = qemu_binary_name(arch)
    cands = []
    if explicit:
        cands.append(explicit)
    envp = os.environ.get("QEMU_PATH", "").strip()
    if envp:
        cands.append(envp)
    found = shutil.which(exe)
    if found:
        cands.append(found)
    if platform.system() == "Windows":
        base = os.environ.get("ProgramFiles", r"C:\Program Files")
        cands.append(os.path.join(base, "qemu", exe))
    for c in cands:
        if not c:
            continue
        if os.path.isfile(c):
            return os.path.abspath(c), qemu_version(os.path.abspath(c))
        w = shutil.which(c)
        if w:
            return os.path.abspath(w), qemu_version(os.path.abspath(w))
    return "", ""


def relpath_display(path, base=None):
    """把绝对路径转成尽量简短的展示路径（优先相对 cwd，其次 basename）。"""
    base = base or os.getcwd()
    try:
        rel = os.path.relpath(os.path.abspath(path), os.path.abspath(base))
        if not rel.startswith(".."):
            return rel.replace("\\", "/")
    except ValueError:
        pass
    return os.path.basename(path)


def write_json(obj):
    import json
    print(json.dumps(obj, ensure_ascii=False, indent=1))
