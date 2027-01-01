#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kernel_qemu_launch.py — 内核题 QEMU 启动编排（2.1.0-beta4）。

自动从题目目录识别 bzImage/Image/vmlinux + rootfs(cpio/initramfs/ext) + 现有 run.sh 参数，
生成 launch.json、run.sh、run.ps1、kernel.gdb；默认只生成不执行，加 --run 才会真正启动本地 QEMU。
支持 --protections full/off/no-kaslr/no-smep/no-smap/no-kpti/debug（可自定义组合）。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kernel_common import (  # noqa: E402
    detect_kernel_image, find_flags, find_qemu, inspect_rootfs_bytes, qemu_binary_name,
    read_limited, relpath_display, write_json,
)

DEFAULT_CMDLINE = "console=ttyS0 quiet oops=panic panic=1"


def _parse_script(text):
    info = {"kernel": "", "initrd": "", "append": "", "cpu": "", "memory": "", "smp": "", "machine": ""}
    for key, flag in (("kernel", "-kernel"), ("initrd", "-initrd"), ("cpu", "-cpu"),
                      ("memory", "-m"), ("smp", "-smp"), ("machine", "-machine")):
        m = re.search(re.escape(flag) + r"\s+([^\s]+)", text)
        if m:
            info[key] = m.group(1).strip("\"'")
    m = re.search(r"-append\s+([\"'])(.*?)\1", text)
    if m:
        info["append"] = m.group(2).strip()
    else:
        m = re.search(r"-append\s+([^\r\n]+)", text)
        if m:
            info["append"] = m.group(1).strip().strip("\"'")
    return info


def _sniff_rootfs(path, size):
    """快速识别 rootfs；返回 info 或 None。"""
    try:
        head = read_limited(path, 8192)
    except OSError:
        return None
    name = os.path.basename(path).lower()
    rf_named = any(k in name for k in ("rootfs", "initramfs", "initrd", "cpio", "ramdisk"))
    if head[:6] in (b"070701", b"070702"):
        return {"format": "newc_cpio", "compression": "none"}
    if len(head) >= 1082 and head[1080:1082] == b"\x53\xef" and (rf_named or name.endswith((".img", ".ext4", ".ext2"))):
        return {"format": "ext_image", "compression": "none"}
    if head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\x00" or head[:4] == b"\x28\xb5\x2f\xfd":
        if not rf_named and size > 64 * 1024 * 1024:
            return None
        try:
            data = read_limited(path, min(max(size, 1), 128 * 1024 * 1024))
        except OSError:
            return None
        info = inspect_rootfs_bytes(data)
        if info["is_rootfs"]:
            return {"format": info["format"], "compression": info["compression"]}
    return None


def _discover_files(target):
    """题目目录递归收集文件（最多 4 层 / 300 个），与 kernel_triage 的目录发现保持一致。"""
    if os.path.isfile(target):
        start_dir = os.path.dirname(os.path.abspath(target))
        preferred = [os.path.abspath(target)]
        files = []
        try:
            names = sorted(os.listdir(start_dir))
        except OSError:
            names = []
        for n in names:
            p = os.path.join(start_dir, n)
            if os.path.isfile(p) and os.path.abspath(p) not in preferred:
                files.append(os.path.abspath(p))
        return start_dir, preferred, preferred + files

    start_dir = os.path.abspath(target)
    files = []
    max_files = 300
    root_depth = start_dir.rstrip(os.sep).count(os.sep)
    for cur, dirs, names in os.walk(start_dir):
        dirs[:] = sorted(d for d in dirs if d not in (".git", ".ctfkit", "node_modules", "__pycache__"))
        if os.path.abspath(cur).rstrip(os.sep).count(os.sep) - root_depth >= 4:
            dirs[:] = []
        for n in sorted(names):
            p = os.path.join(cur, n)
            if os.path.isfile(p):
                files.append(os.path.abspath(p))
                if len(files) >= max_files:
                    return start_dir, [], files
    return start_dir, [], files


def _discover(target):
    """在 target 文件/目录（含题目子目录）发现 kernel/rootfs/run script。"""
    start_dir, preferred, files = _discover_files(target)

    script = None
    script_info = {}
    for p in files:
        low = os.path.basename(p).lower()
        if low.endswith(".sh") or low.startswith("run") and low.endswith((".sh", ".bat", ".ps1")):
            try:
                txt = read_limited(p, 64 * 1024).decode("utf-8", "replace")
            except OSError:
                continue
            if "qemu-system" in txt or "-kernel" in txt:
                script = os.path.abspath(p)
                script_info = _parse_script(txt)
                break

    images, rootfs = [], []
    for p in files:
        try:
            size = os.path.getsize(p)
        except OSError:
            continue
        if size < 64:
            continue
        low = os.path.basename(p).lower()
        if low.endswith((".sh", ".py", ".md", ".txt", ".json", ".gdb")):
            continue
        # kernel image：读前 32MB 即可识别 bzImage/ARM64 Image/vmlinux banner
        try:
            head = read_limited(p, min(size, 32 * 1024 * 1024))
        except OSError:
            continue
        if low.endswith(".ko") or (head[:4] == b"\x7fELF" and b"vermagic=" in head[:1024 * 1024]):
            continue
        ki = detect_kernel_image(head, p)
        if ki["is_kernel"]:
            images.append({"path": os.path.abspath(p), "name": os.path.basename(p), "size": size, **ki})
            continue
        ri = _sniff_rootfs(p, size)
        if ri:
            rootfs.append({"path": os.path.abspath(p), "name": os.path.basename(p), "size": size, **ri})

    # 从启动脚本解析的相对路径补充候选：相对路径以脚本所在目录为基准，找不到再回退题目根目录
    script_dir = os.path.dirname(script) if script else start_dir
    for key, bucket in (("kernel", "image"), ("initrd", "rootfs")):
        ref = script_info.get(key, "")
        if not ref:
            continue
        cand = ref if os.path.isabs(ref) else os.path.join(script_dir, ref)
        if not os.path.isfile(cand) and not os.path.isabs(ref):
            cand = os.path.join(start_dir, ref)
        if os.path.isfile(cand):
            ab = os.path.abspath(cand)
            if bucket == "image":
                if not any(x["path"] == ab for x in images):
                    try:
                        head = read_limited(cand, min(os.path.getsize(cand), 32 * 1024 * 1024))
                        ki = detect_kernel_image(head, cand)
                        images.append({"path": ab, "name": os.path.basename(ab), "size": os.path.getsize(cand), **ki})
                    except OSError:
                        pass
            elif not any(x["path"] == ab for x in rootfs):
                ri = _sniff_rootfs(cand, os.path.getsize(cand))
                if ri:
                    rootfs.append({"path": ab, "name": os.path.basename(ab), "size": os.path.getsize(cand), **ri})

    def img_rank(im):
        n = im["name"].lower()
        if im["kind"] == "bzImage" or "bzimage" in n or "vmlinuz" in n:
            return 0
        if im["kind"] == "vmlinux":
            return 1
        return 2

    def rf_rank(r):
        n = r["name"].lower()
        if n in ("rootfs.cpio", "rootfs.cpio.gz", "initramfs.cpio", "initramfs.cpio.gz", "initrd", "initrd.gz"):
            return 0
        if any(k in n for k in ("rootfs", "initramfs", "initrd", "cpio", "ramdisk")):
            return 1
        return 2

    images.sort(key=lambda x: (img_rank(x), x["name"].lower()))
    rootfs.sort(key=lambda x: (rf_rank(x), x["name"].lower()))
    return {
        "start_dir": start_dir, "script": script, "script_info": script_info,
        "image": images[0] if images else None, "images": images,
        "rootfs": rootfs[0] if rootfs else None, "rootfs_list": rootfs,
    }


def _parse_protections(raw):
    toks = [t for t in re.split(r"[\s,]+", (raw or "full").strip().lower()) if t]
    if not toks:
        toks = ["full"]
    prot = {"kaslr": True, "smep": True, "smap": True, "kpti": True}
    debug = False
    unknown = []
    for t in toks:
        if t == "full":
            for k in prot:
                prot[k] = True
        elif t in ("off", "none"):
            for k in prot:
                prot[k] = False
        elif t == "debug":
            debug = True
        elif t in ("no-kaslr", "nokaslr", "kaslr=off"):
            prot["kaslr"] = False
        elif t in ("no-smep", "nosmep"):
            prot["smep"] = False
        elif t in ("no-smap", "nosmap"):
            prot["smap"] = False
        elif t in ("no-kpti", "nopti", "pti=off", "kpti=off"):
            prot["kpti"] = False
        else:
            unknown.append(t)
    return prot, debug, unknown


def _append_cmdline(base, prot):
    tokens = [t for t in re.split(r"\s+", (base or DEFAULT_CMDLINE).strip()) if t]
    low = {t.lower() for t in tokens}
    def add(tok):
        if tok.lower() not in low:
            tokens.append(tok)
            low.add(tok.lower())
    if not prot["kaslr"]:
        add("nokaslr")
    if not prot["smep"]:
        add("nosmep")
    if not prot["smap"]:
        add("nosmap")
    if not prot["kpti"]:
        add("pti=off")
    return " ".join(tokens)


def _cpu_arg(arch, explicit, prot):
    if explicit:
        return explicit
    if arch in ("amd64", "i386"):
        cpu = "kvm64"
        if prot["smep"]:
            cpu += ",+smep"
        if prot["smap"]:
            cpu += ",+smap"
        return cpu
    if arch == "arm64":
        return "cortex-a57"
    return ""


def _norm_arch(raw, image_arch):
    r = (raw or "auto").strip().lower()
    if r in ("", "auto"):
        r = image_arch or "amd64"
    if r in ("x86_64", "x64", "amd64"):
        return "amd64"
    if r in ("i386", "x86", "i686"):
        return "i386"
    if r in ("arm64", "aarch64"):
        return "arm64"
    return r


def _ps_quote(s):
    return "'" + str(s).replace("'", "''") + "'"


def main():
    ap = argparse.ArgumentParser(description="CTFkit 内核题 QEMU 启动编排")
    ap.add_argument("--target", default="", help="内核题目目录或单个文件（bzImage/rootfs/.ko/run.sh）")
    ap.add_argument("--kernel", default="", help="手动指定内核镜像（bzImage/Image/vmlinux）")
    ap.add_argument("--initrd", default="", help="手动指定 initrd/rootfs（cpio 或压缩 cpio）")
    ap.add_argument("--arch", default="auto", help="架构：auto/amd64/i386/arm64（可自定义）")
    ap.add_argument("--cpu", default="", help="自定义 QEMU -cpu（留空按保护自动选择 kvm64,+smep,+smap）")
    ap.add_argument("--qemu", default="", help="手动指定 QEMU 可执行文件（留空自动查找）")
    ap.add_argument("--memory", default="256M", help="内存（默认 256M，可写 512M）")
    ap.add_argument("--smp", type=int, default=2, help="CPU 核数（默认 2）")
    ap.add_argument("--append", default="", help="内核 cmdline（覆盖脚本/默认值；保护关项仍会追加）")
    ap.add_argument("--protections", default="full",
                    help="保护预设：full/off/no-kaslr/no-smep/no-smap/no-kpti/debug（可逗号组合或自定义）")
    ap.add_argument("--extra-args", default="", help="额外 QEMU 参数（按 shell 规则分词追加）")
    ap.add_argument("--out-dir", default="scripts/qemu", help="生成脚本输出目录（默认 scripts/qemu）")
    ap.add_argument("--run", action="store_true", help="生成后真正启动本地 QEMU（默认仅生成脚本）")
    ap.add_argument("--timeout", type=float, default=20, help="--run 时最长等待秒数")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if not a.target and not a.kernel:
        err = {"ok": False, "error": "需要 --target（题目目录/文件）或 --kernel（内核镜像）至少一个"}
        if a.json:
            write_json(err)
        else:
            print(f"[-] {err['error']}")
        return 2

    target = os.path.abspath(a.target) if a.target else ""
    if target and not os.path.exists(target):
        err = {"ok": False, "error": f"目标不存在：{target}"}
        if a.json:
            write_json(err)
        else:
            print(f"[-] {err['error']}")
        return 2

    disc = _discover(target) if target else {
        "start_dir": os.path.dirname(os.path.abspath(a.kernel)), "script": None, "script_info": {},
        "image": None, "images": [], "rootfs": None, "rootfs_list": [],
    }
    start_dir = disc["start_dir"]

    # 手动指定优先
    kernel = None
    if a.kernel:
        kp = os.path.abspath(a.kernel)
        if not os.path.isfile(kp):
            err = {"ok": False, "error": f"内核镜像不存在：{kp}"}
            if a.json:
                write_json(err)
            else:
                print(f"[-] {err['error']}")
            return 2
        try:
            head = read_limited(kp, min(os.path.getsize(kp), 32 * 1024 * 1024))
            ki = detect_kernel_image(head, kp)
        except OSError as e:
            ki = {"is_kernel": False, "error": str(e)}
        kernel = {"path": kp, "name": os.path.basename(kp), "size": os.path.getsize(kp), **ki}
    elif disc["image"]:
        kernel = disc["image"]

    if not kernel:
        err = {"ok": False, "error": "未找到内核镜像（bzImage/Image/vmlinux）；请用 --kernel 指定，或把 kernel 与 rootfs 放在同一题目目录"}
        if a.json:
            write_json(err)
        else:
            print(f"[-] {err['error']}")
        return 2

    initrd = None
    disk = None
    if a.initrd:
        ip = os.path.abspath(a.initrd)
        if not os.path.isfile(ip):
            err = {"ok": False, "error": f"initrd/rootfs 不存在：{ip}"}
            if a.json:
                write_json(err)
            else:
                print(f"[-] {err['error']}")
            return 2
        ri = _sniff_rootfs(ip, os.path.getsize(ip)) or {"format": "unknown", "compression": "unknown"}
        initrd = {"path": ip, "name": os.path.basename(ip), "size": os.path.getsize(ip), **ri}
    elif disc["rootfs"]:
        initrd = disc["rootfs"]

    if initrd:
        if initrd["format"] == "ext_image":
            disk = initrd
            initrd = None
        elif initrd["format"] not in ("newc_cpio",):
            # 未知格式仍按 initrd 传给 QEMU，让用户可自行调整
            pass

    arch = _norm_arch(a.arch, kernel.get("arch") or (initrd or {}).get("arch") or "")
    prot, debug, unknown_prot = _parse_protections(a.protections)

    script_info = disc["script_info"] or {}
    base_append = a.append or script_info.get("append") or DEFAULT_CMDLINE
    append = _append_cmdline(base_append, prot)
    cpu = _cpu_arg(arch, a.cpu, prot)

    qemu_bin, qemu_ver = find_qemu(arch, a.qemu)
    available = bool(qemu_bin)
    if available:
        qemu_cmd = qemu_bin
    else:
        qemu_cmd = qemu_binary_name(arch)

    memory = str(a.memory).strip() or "256M"
    if re.fullmatch(r"\d+", memory):
        memory += "M"
    smp = max(1, int(a.smp))

    args = [qemu_cmd, "-m", memory, "-smp", str(smp), "-kernel", kernel["path"]]
    if initrd:
        args += ["-initrd", initrd["path"]]
    if disk:
        args += ["-drive", f"file={disk['path']},format=raw,if=virtio"]
    args += ["-append", append, "-nographic", "-no-reboot"]
    if arch == "arm64":
        args = [args[0], "-machine", "virt", "-cpu", cpu or "cortex-a57"] + args[1:]
    elif arch in ("riscv64", "riscv32"):
        args = [args[0], "-machine", "virt"] + args[1:]
        if cpu:
            args += ["-cpu", cpu]
    elif cpu:
        args += ["-cpu", cpu]
    if debug:
        args += ["-s", "-S"]
    extra = []
    if a.extra_args.strip():
        try:
            extra = shlex.split(a.extra_args.strip())
        except ValueError as e:
            err = {"ok": False, "error": f"--extra-args 解析失败：{e}"}
            if a.json:
                write_json(err)
            else:
                print(f"[-] {err['error']}")
            return 2
        args += extra
    if not any(x == "-net" or x.startswith("-netdev") or x == "-nic" for x in extra):
        args += ["-net", "none"]
    args += ["-monitor", "none"]

    # 输出目录与脚本
    out_dir = os.path.abspath(a.out_dir or "scripts/qemu")
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError as e:
        err = {"ok": False, "error": f"无法创建输出目录 {out_dir}：{e}"}
        if a.json:
            write_json(err)
        else:
            print(f"[-] {err['error']}")
        return 2

    run_sh = os.path.join(out_dir, "run.sh")
    run_ps1 = os.path.join(out_dir, "run.ps1")
    gdb_path = os.path.join(out_dir, "kernel.gdb")
    launch_json = os.path.join(out_dir, "launch.json")

    sh_lines = [
        "#!/bin/sh",
        "# CTFkit kernel_qemu_launch generated script",
        f"# arch={arch} protections={a.protections} kernel={kernel['name']}"
        + (f" initrd={initrd['name']}" if initrd else "")
        + (f" disk={disk['name']}" if disk else ""),
        "# 调试：qemu 加 -s -S 后，另一个终端执行 gdb -x kernel.gdb",
        "exec " + " ".join(shlex.quote(x) for x in args),
    ]
    with open(run_sh, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(sh_lines) + "\n")
    try:
        os.chmod(run_sh, 0o755)
    except OSError:
        pass

    ps_lines = [
        "# CTFkit kernel_qemu_launch generated PowerShell script",
        f"# arch={arch} protections={a.protections}",
        "$ErrorActionPreference = 'Stop'",
        "& " + " ".join(_ps_quote(x) for x in args),
        "exit $LASTEXITCODE",
    ]
    with open(run_ps1, "w", encoding="utf-8-sig", newline="\r\n") as f:
        f.write("\n".join(ps_lines) + "\n")

    sym_file = kernel["path"]
    # 同目录有 vmlinux 则优先作为 gdb 符号文件
    for cand in ("vmlinux", "vmlinux.elf"):
        p = os.path.join(start_dir, cand)
        if os.path.isfile(p):
            sym_file = p
            break
    # gdb symbol-file 需要加引号并转成正斜杠，避免含空格路径被拆成多个参数
    gdb_sym_file = sym_file.replace("\\", "/").replace('"', '\\"')
    gdb_lines = [
        "# CTFkit generated GDB script (配合 run.sh 中 -s -S 或手动 -s 使用)",
        "set pagination off",
        "set confirm off",
        "target remote :1234",
        f'symbol-file "{gdb_sym_file}"',
        "# 在需要的符号/地址下断点后 continue：",
        "# b start_kernel",
        "# b *0xffffffff81000000",
        "continue",
    ]
    with open(gdb_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(gdb_lines) + "\n")

    command_display = " ".join(
        x if re.fullmatch(r"[A-Za-z0-9_@%+=:,./\\-]+", x) else '"' + x.replace('"', '\\"') + '"'
        for x in args
    )
    protections_display = {k: ("on" if v else "off") for k, v in prot.items()}
    launch_obj = {
        "generated_by": "ctfkit kernel_qemu_launch",
        "target": target,
        "start_dir": start_dir,
        "arch": arch,
        "kernel": kernel,
        "initrd": initrd,
        "disk": disk,
        "qemu": {"binary": qemu_cmd, "available": available, "version": qemu_ver},
        "args": args,
        "command": command_display,
        "append": append,
        "cpu": cpu,
        "memory": memory,
        "smp": smp,
        "protections": protections_display,
        "debug": debug,
        "script": disc["script"],
        "gdb_script": gdb_path,
    }
    with open(launch_json, "w", encoding="utf-8") as f:
        json.dump(launch_obj, f, ensure_ascii=False, indent=1)

    hints = []
    if not available:
        hints.append(f"本机未检测到 {qemu_binary_name(arch)}：脚本已生成，安装 QEMU 并加入 PATH 后运行 {relpath_display(run_sh)}")
    if initrd and initrd["format"] == "unknown":
        hints.append(f"rootfs 格式未识别（{initrd['name']}），已按 -initrd 传入，必要时手动改脚本")
    if disk:
        hints.append("rootfs 是 ext 磁盘镜像：已用 -drive ... if=virtio 挂载，cmdline 可能需要 root=/dev/vda rw")
    if debug:
        hints.append("debug 预设已加 -s -S：QEMU 启动即暂停等待 gdb，执行 gdb -x kernel.gdb 连接 :1234")
    if unknown_prot:
        hints.append("未识别的保护词（已忽略）：" + ", ".join(unknown_prot))
    if script_info and script_info.get("append") and not a.append:
        hints.append(f"沿用启动脚本 {os.path.basename(disc['script'] or '')} 的 cmdline 作为基准")
    if not initrd and not disk:
        hints.append("未发现 rootfs/initrd：仅用 -kernel 引导，可能需要手动补 --initrd")

    # 可选执行
    run_result = None
    flags = []
    ok = True
    exit_code = 0
    error = None
    if a.run:
        if not available:
            ok = False
            exit_code = 2
            error = f"未找到 QEMU（{qemu_binary_name(arch)}），无法 --run；脚本与 launch.json 已生成"
        else:
            t0 = time.time()
            timed_out = False
            stdout = ""
            rc = None
            try:
                proc = subprocess.Popen(args, cwd=start_dir, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                try:
                    out_b, _ = proc.communicate(timeout=max(1.0, a.timeout))
                except subprocess.TimeoutExpired:
                    timed_out = True
                    proc.kill()
                    out_b, _ = proc.communicate()
                stdout = (out_b or b"").decode("utf-8", "replace")
                rc = proc.returncode
            except Exception as e:  # noqa: BLE001
                ok = False
                exit_code = 2
                error = f"启动 QEMU 失败：{e}"
            if error is None:
                boot = bool(re.search(r"Linux version|Run /init|Please press Enter|/ #|login:", stdout))
                panic = bool(re.search(r"Kernel panic|end Kernel panic|Oops:|BUG:", stdout))
                flags = find_flags((out_b or b""))
                tail = stdout[-6000:]
                run_result = {
                    "executed": True,
                    "status": "timeout" if timed_out else ("exited" if rc == 0 else "failed"),
                    "returncode": rc,
                    "timed_out": timed_out,
                    "duration_ms": int((time.time() - t0) * 1000),
                    "boot_detected": boot,
                    "panic_detected": panic,
                    "stdout_tail": tail,
                    "stderr_tail": "",
                    "flags": flags,
                }
                run_ok = boot and not panic and (timed_out or rc == 0)
                if not run_ok:
                    ok = False
                    exit_code = 1
                    how = "超时" if timed_out else f"退出码 {rc}"
                    if panic:
                        error = f"QEMU 运行检测到内核 panic（{how}），未成功启动"
                    elif not boot:
                        error = f"QEMU 运行未检测到内核启动日志（{how}）"
                    else:
                        error = f"QEMU 已检测到内核启动但进程异常退出（{how}）"
                if run_ok and timed_out:
                    hints.append("QEMU 已启动并输出内核日志；timeout 结束属正常（原脚本会一直运行）")
                elif run_ok:
                    hints.append("QEMU 正常启动并退出")
                elif panic:
                    hints.append("QEMU 检测到 Kernel panic/Oops：请检查 rootfs/init、cmdline 与保护参数")
                elif not boot:
                    hints.append("QEMU 运行未检测到内核启动日志，请检查 kernel/rootfs/arch 与 launch.json")

    # 修改 launch.json 在 run 之后补齐 run 信息（保持脚本自描述）
    if run_result is not None:
        launch_obj["run"] = run_result
        try:
            with open(launch_json, "w", encoding="utf-8") as f:
                json.dump(launch_obj, f, ensure_ascii=False, indent=1)
        except OSError:
            pass

    parts = [f"内核 QEMU 启动脚本：{kernel['name']}"]
    if initrd:
        parts.append(f"+ {initrd['name']}")
    if disk:
        parts.append(f"+ 磁盘 {disk['name']}")
    parts.append(f"→ {relpath_display(run_sh)}（{arch}，{protections_display}）")
    if not available:
        parts.append("QEMU 未安装（仅生成脚本）")
    elif not a.run:
        parts.append("未执行（默认 dry-run，加 --run 启动）")
    summary = " ".join(parts)

    out = {
        "ok": ok,
        "error": error,
        "target": target,
        "start_dir": start_dir,
        "script": disc["script"],
        "arch": arch,
        "kernel": kernel,
        "initrd": initrd,
        "disk": disk,
        "qemu_binary": qemu_cmd,
        "qemu_available": available,
        "qemu_version": qemu_ver,
        "args": args,
        "command": command_display,
        "append": append,
        "cpu": cpu,
        "memory": memory,
        "smp": smp,
        "protections": protections_display,
        "debug": debug,
        "script_path": relpath_display(run_sh),
        "script_paths": {
            "sh": relpath_display(run_sh),
            "ps1": relpath_display(run_ps1),
            "gdb": relpath_display(gdb_path),
            "launch_json": relpath_display(launch_json),
        },
        "script_abs": {
            "sh": run_sh, "ps1": run_ps1, "gdb": gdb_path, "launch_json": launch_json,
        },
        "flags": flags,
        "run": run_result,
        "summary": summary,
        "hints": hints,
    }
    if a.json:
        write_json(out)
    else:
        print("KernelQemuLaunch")
        print(f"[+] {summary}")
        print(f"[+] 命令: {command_display}")
        print(f"[+] cmdline: {append}")
        print(f"[+] 文件: {run_sh}")
        if run_result:
            print(f"[+] 运行: status={run_result['status']} boot={run_result['boot_detected']} panic={run_result['panic_detected']}")
            if run_result.get("stdout_tail"):
                print("--- output tail ---")
                print(run_result["stdout_tail"][-2000:])
        for h in hints:
            print(f"[*] {h}")
        if error:
            print(f"[-] {error}")
    return exit_code if not ok else 0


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
