#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kernel_rootfs_scan.py — 扫描/安全解包内核题 rootfs（newc cpio / gzip / bzip2 / xz）。

输出成员列表、init 脚本、SUID 文件、flag 候选；--out 时只写安全相对路径的常规文件，
拒绝 ../ 与绝对路径成员，不创建符号链接。不执行 rootfs 内任何文件、不联网。
"""
from __future__ import annotations

import argparse
import os
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kernel_common import (  # noqa: E402
    decompress_auto, find_flags, parse_cpio_newc, read_limited, safe_rel_path, write_json,
)

INIT_NAMES = {"init", "linuxrc", "rcs", "rc.local", "s00mountvirtfs"}
INTERESTING_NAMES = {"flag", "flag.txt", "root", "passwd", "shadow", "authorized_keys", "profile", "inittab"}


def _mode_text(mode):
    return stat.filemode(stat.S_IFMT(mode) | (mode & 0o7777))


def _looks_init(path, data):
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    if base in INIT_NAMES or low.startswith("etc/init.d/") or "/init.d/" in low:
        return True
    if data[:2] == b"#!" and (b"/bin/sh" in data[:120] or b"busybox" in data[:200]):
        return True
    if b"BusyBox v" in data[:4096] or b"Set up hotplug" in data[:4096]:
        return True
    return False


def _snippet(data, n=300):
    text = data[:n].decode("utf-8", "replace").replace("\x00", "")
    return " ".join(text.split())


def main():
    ap = argparse.ArgumentParser(description="CTFkit 内核 rootfs 扫描")
    ap.add_argument("--file", required=True, help="rootfs 文件（cpio / cpio.gz / cpio.xz / cpio.bz2，或解压后的 newc cpio）")
    ap.add_argument("--out", default="", help="安全解包输出目录（可选）")
    ap.add_argument("--max-mb", type=float, default=128, help="最多读取/解压输入 MB")
    ap.add_argument("--max-entry-kb", type=int, default=512, help="单成员扫描/解包上限 KB")
    ap.add_argument("--max-entries", type=int, default=2000, help="最多解析成员数")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    path = os.path.abspath(a.file)
    if not os.path.isfile(path):
        err = {"ok": False, "error": f"rootfs 文件不存在：{path}"}
        if a.json:
            write_json(err)
        else:
            print(f"[-] {err['error']}")
        return 2

    try:
        fmt, comp, err, entries, truncated = "cpio", "none", None, [], False
        limit = max(1, int(a.max_mb * 1024 * 1024))
        with open(path, "rb") as f:
            raw_in = f.read(limit)
        data, comp, derr = decompress_auto(raw_in)
        if derr:
            err = derr
        elif data is None:
            err = "无法解压 rootfs"
        elif data[:2] == b"\x7fELF" or data[:4] != b"0707":
            # 允许前导空白/对齐少量 0，但仍要求能找到 070701/070702
            pos = data.find(b"070701")
            if pos < 0:
                pos = data.find(b"070702")
            if pos < 0 or pos > 1024:
                err = "解压后不是 newc cpio（缺少 070701/070702 魔数）"
            else:
                data = data[pos:]
        if err is None:
            entries, perr, truncated = parse_cpio_newc(data, max_entries=max(1, a.max_entries))
            if perr:
                err = perr
        if err is not None:
            out_err = {"ok": False, "error": err, "file": path, "compression": comp}
            if a.json:
                write_json(out_err)
            else:
                print(f"[-] {err}")
            return 2

        max_scan = max(1, int(a.max_entry_kb * 1024))
        files, dirs, symlinks, others = [], [], [], []
        flags, interesting, init_files, suid_files, warnings = [], [], [], [], []
        seen_flags = set()
        entries_out = []
        extracted_files = 0
        skipped_large = 0
        skipped_unsafe = 0
        skipped_symlinks = 0
        out_root = os.path.abspath(a.out) if a.out else ""
        if out_root:
            os.makedirs(out_root, exist_ok=True)

        for e in entries:
            raw_name = e["name"]
            rel = safe_rel_path(raw_name)
            if e["type"] == "dir":
                dirs.append(rel or raw_name)
            elif e["type"] == "file":
                files.append(rel or raw_name)
            elif e["type"] == "symlink":
                symlinks.append(rel or raw_name)
            else:
                others.append(rel or raw_name)

            if len(entries_out) < min(a.max_entries, 500):
                entries_out.append({
                    "path": rel or raw_name, "type": e["type"], "size": e["size"],
                    "mode": _mode_text(e["mode"]), "uid": e["uid"], "gid": e["gid"],
                })

            if e["type"] == "file":
                blob = e["data"][:max_scan]
                # flag 扫描：即使超过单成员上限也扫描已截断部分（避免大文件漏 flag）
                for f in find_flags(blob):
                    if f not in seen_flags:
                        seen_flags.add(f)
                        flags.append(f)
                base = (rel or raw_name).rsplit("/", 1)[-1].lower()
                if _looks_init(rel or raw_name, blob):
                    init_files.append({"path": rel or raw_name, "size": e["size"], "snippet": _snippet(blob, 260)})
                if base in INTERESTING_NAMES or base.startswith("flag."):
                    interesting.append(rel or raw_name)
                if e["mode"] & 0o4000:
                    suid_files.append(rel or raw_name)

                if out_root:
                    if rel is None:
                        skipped_unsafe += 1
                    elif e["size"] > max_scan:
                        skipped_large += 1
                    else:
                        dest = os.path.abspath(os.path.join(out_root, rel))
                        try:
                            inside = os.path.commonpath([out_root, dest]) == out_root
                        except ValueError:
                            inside = False
                        if not inside:
                            skipped_unsafe += 1
                        else:
                            os.makedirs(os.path.dirname(dest), exist_ok=True)
                            with open(dest, "wb") as wf:
                                wf.write(e["data"])
                            extracted_files += 1
            elif out_root:
                if e["type"] == "dir" and rel:
                    dest = os.path.abspath(os.path.join(out_root, rel))
                    try:
                        if os.path.commonpath([out_root, dest]) == out_root:
                            os.makedirs(dest, exist_ok=True)
                    except ValueError:
                        skipped_unsafe += 1
                elif e["type"] == "symlink":
                    # 不创建 symlink，避免 rootfs 内链接指向宿主敏感路径
                    skipped_symlinks += 1

        # 组合 summary
        summary_parts = [f"rootfs 扫描：{len(entries)} 个成员（{len(files)} 文件 / {len(dirs)} 目录 / {len(symlinks)} 符号链接）"]
        if comp != "none":
            summary_parts.append(f"{comp} 压缩")
        if init_files:
            summary_parts.append("init=" + ", ".join(x["path"] for x in init_files[:3]))
        if flags:
            summary_parts.append(f"命中 {len(flags)} 个 flag")
        if out_root:
            summary_parts.append(f"已安全解包 {extracted_files} 个文件")
        summary = "；".join(summary_parts)
        hints = []
        if truncated:
            hints.append(f"成员数超过 --max-entries={a.max_entries}，列表已截断")
        if symlinks and out_root:
            hints.append(f"出于安全考虑未创建 {skipped_symlinks} 个符号链接；如需查看链接目标请读 entries")
        if init_files:
            hints.append("rootfs 的 init/启动脚本可用于确认 flag 路径、权限与模块加载逻辑")
        if flags:
            hints.append("rootfs 静态扫描已命中 flag，可直接在结果中查看")
        if not flags:
            hints.append("rootfs 未直接命中 flag（可能在 /root、需运行时读取或二进制内）")

        out = {
            "ok": True,
            "file": path,
            "format": fmt,
            "compression": comp,
            "entries_count": len(entries),
            "files_count": len(files),
            "dirs_count": len(dirs),
            "symlinks_count": len(symlinks),
            "other_count": len(others),
            "truncated": truncated,
            "entries": entries_out,
            "flags": flags,
            "init_files": init_files[:20],
            "interesting_files": interesting[:100],
            "suid_files": suid_files[:100],
            "extracted": {
                "out_dir": out_root,
                "count": extracted_files,
                "skipped_large": skipped_large,
                "skipped_unsafe": skipped_unsafe,
                "skipped_symlinks": skipped_symlinks,
            } if out_root else None,
            "summary": summary,
            "hints": hints,
            "warnings": warnings,
        }
        if a.json:
            write_json(out)
        else:
            print("KernelRootfsScan")
            print(f"[+] {summary}")
            for it in entries_out[:20]:
                print(f"    {it['mode']} {it['size']:>8} {it['path']}")
            for inf in init_files[:5]:
                print(f"[+] init: {inf['path']} :: {inf['snippet'][:140]}")
            if flags:
                print("[+] flag:", ", ".join(flags))
            for h in hints:
                print(f"[*] {h}")
        return 0
    except Exception as e:  # noqa: BLE001
        if a.json:
            write_json({"ok": False, "error": str(e)})
        else:
            print(f"[-] 错误: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
