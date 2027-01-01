#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_beta4_kernel_tools.py — 2.1.0-beta4 内核 QEMU 工具行为测试（仅标准库 + 现场造镜像/cpio）。"""
import gzip
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = os.path.join(ROOT, "v2", "tools", "kernel", "33_kernel_qemu")
TMP = tempfile.mkdtemp(prefix="ctfkit-kernel-test-")


def run(script, *args, expect=0):
    p = subprocess.run([sys.executable, os.path.join(TOOLS, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    assert p.returncode == expect, (script, args, p.returncode, p.stdout[-800:], p.stderr[-800:])
    return p.stdout


def run_json(script, *args, expect=0):
    return json.loads(run(script, *args, "--json", expect=expect))


def tmp_path(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def build_bzimage(version=b"5.15.0-ctf"):
    data = bytearray(8192)
    data[0x202:0x206] = b"HdrS"
    banner = b"Linux version " + version + b" (ctf@build) #1 SMP PREEMPT\n\x00"
    data[0x400:0x400 + len(banner)] = banner
    return bytes(data)


def _cpio_entry(name, mode, data=b"", ino=1, uid=0, gid=0):
    nb = name.encode() + b"\x00"
    fields = b"".join(f"{v:08x}".encode() for v in (
        ino, mode, uid, gid, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0,
    ))
    head = b"070701" + fields
    out = head + nb
    out += b"\x00" * ((4 - len(out) % 4) % 4)
    out += data
    out += b"\x00" * ((4 - len(out) % 4) % 4)
    return out


def build_cpio(entries):
    out = b""
    for i, (name, mode, data) in enumerate(entries, 1):
        out += _cpio_entry(name, mode, data, ino=i)
    out += _cpio_entry("TRAILER!!!", 0, b"", ino=999)
    return out


def make_fixture_dir():
    d = os.path.join(TMP, "challenge")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "bzImage"), "wb").write(build_bzimage())
    cpio = build_cpio([
        (".", 0o040755, b""),
        ("init", 0o100755, b"#!/bin/sh\nmount -t proc proc /proc\necho 1 > /proc/sys/kernel/kptr_restrict\n/bin/sh\n"),
        ("flag", 0o100644, b"flag{b4_rootfs_scan_ok}\n"),
        ("etc", 0o040755, b""),
        ("etc/shadow", 0o100600, b"root:*:0:0:99999:7:::\n"),
        ("bin", 0o040755, b""),
        ("bin/suid", 0o104755, b"\x7fELF" + b"\x00" * 32),
    ])
    open(os.path.join(d, "rootfs.cpio.gz"), "wb").write(gzip.compress(cpio))
    open(os.path.join(d, "vuln.ko"), "wb").write(b"\x7fELF" + b"\x00" * 60 + b"vermagic=5.15.0-ctf SMP mod_unload\n\x00")
    open(os.path.join(d, "kernel.config"), "w", encoding="utf-8").write(
        "CONFIG_RANDOMIZE_BASE=y\nCONFIG_X86_SMEP=y\nCONFIG_X86_SMAP=n\n"
        "CONFIG_PAGE_TABLE_ISOLATION=y\nCONFIG_STATIC_USERMODEHELPER=n\n"
        "CONFIG_STACKPROTECTOR=y\n"
    )
    open(os.path.join(d, "run.sh"), "w", encoding="utf-8").write(
        "#!/bin/sh\nqemu-system-x86_64 -m 256M -kernel ./bzImage -initrd ./rootfs.cpio.gz "
        "-append \"console=ttyS0 quiet oops=panic panic=1\" -cpu kvm64,+smep,+smap -nographic\n"
    )
    return d


def test_kernel_triage_bundle_and_single_files():
    d = make_fixture_dir()
    j = run_json("kernel_triage.py", "--target", d)
    assert j["ok"] and j["is_kernel"] and j["kind"] == "kernel_bundle", j
    assert j["kernel"]["version"] == "5.15.0-ctf" and j["kernel"]["arch"] == "amd64", j["kernel"]
    assert j["rootfs"]["format"] == "newc_cpio" and j["rootfs"]["compression"] == "gzip", j["rootfs"]
    assert j["assets"]["modules"] and "5.15.0-ctf" in j["assets"]["modules"][0]["vermagic"], j["assets"]["modules"]
    assert len(j["assets"]["configs"]) == 1, j["assets"]["configs"]
    prot = j["protections"]
    assert prot["kaslr"] is True and prot["smep"] is True and prot["smap"] is False, prot
    assert prot["kpti"] is True and prot["stack_canary"] is True, prot
    for t in ("kernel_rootfs_scan", "kernel_qemu_launch", "kernel_qemu_env", "kernel_exp_template", "kernel_modinfo"):
        assert t in j["recommended_tools"], (t, j["recommended_tools"])
    assert isinstance(j["hints"], list) and isinstance(j["flags"], list), j
    # 单文件 bzImage
    single = tmp_path("single/bzImage")
    open(single, "wb").write(build_bzimage(b"6.1.0-test"))
    js = run_json("kernel_triage.py", "--target", single)
    assert js["ok"] and js["kind"] == "kernel_image" and js["kernel"]["version"] == "6.1.0-test", js
    # 无 kernel 资产
    plain = tmp_path("plain/readme.txt")
    open(plain, "w", encoding="utf-8").write("hello world")
    jp = run_json("kernel_triage.py", "--target", plain)
    assert jp["ok"] and jp["is_kernel"] is False and jp["kind"] == "unknown", jp
    # 缺失目标
    jm = run_json("kernel_triage.py", "--target", os.path.join(TMP, "nope"), expect=2)
    assert jm["ok"] is False and "不存在" in jm["error"], jm
    out = run("kernel_triage.py", "--target", d)
    assert "KernelTriage" in out and "Linux 5.15.0-ctf" in out and "kernel_qemu_launch" in out, out


def test_kernel_triage_cmdline_disables_protections():
    d = tmp_path("cmdline_dir")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "bzImage"), "wb").write(build_bzimage())
    open(os.path.join(d, "run.sh"), "w", encoding="utf-8").write(
        "qemu-system-x86_64 -kernel bzImage -append \"nokaslr nosmep nosmap pti=off\"\n"
    )
    j = run_json("kernel_triage.py", "--target", d)
    p = j["protections"]
    assert p["kaslr"] is False and p["smep"] is False and p["smap"] is False and p["kpti"] is False, p
    assert j["cmdline"] == "nokaslr nosmep nosmap pti=off", j["cmdline"]


def test_kernel_rootfs_scan_cpio_gzip_extract_and_safety():
    d = make_fixture_dir()
    rf = os.path.join(d, "rootfs.cpio.gz")
    out_dir = tmp_path("rootfs_out")
    j = run_json("kernel_rootfs_scan.py", "--file", rf, "--out", out_dir)
    assert j["ok"] and j["compression"] == "gzip", j
    assert j["files_count"] == 4 and j["dirs_count"] == 3 and j["symlinks_count"] == 0, j
    assert "flag{b4_rootfs_scan_ok}" in j["flags"], j["flags"]
    assert j["init_files"] and j["init_files"][0]["path"] == "init", j["init_files"]
    assert "bin/suid" in j["suid_files"], j["suid_files"]
    assert "flag" in j["interesting_files"] and "etc/shadow" in j["interesting_files"], j["interesting_files"]
    assert os.path.isfile(os.path.join(out_dir, "flag"))
    assert open(os.path.join(out_dir, "flag"), "rb").read() == b"flag{b4_rootfs_scan_ok}\n"
    assert os.path.isfile(os.path.join(out_dir, "init")) and os.path.isfile(os.path.join(out_dir, "bin", "suid"))
    assert j["extracted"]["count"] == 4, j["extracted"]
    # 原始 cpio 直接扫（未压缩）
    raw = build_cpio([("init", 0o100755, b"#!/bin/sh\n/bin/sh\n"), ("root/flag", 0o100644, b"flag{raw_cpio_ok}\n")])
    rawp = tmp_path("rootfs_raw.cpio")
    open(rawp, "wb").write(raw)
    jr = run_json("kernel_rootfs_scan.py", "--file", rawp)
    assert jr["ok"] and jr["compression"] == "none" and "flag{raw_cpio_ok}" in jr["flags"], jr
    # 路径穿越成员：不写盘
    trav = build_cpio([("../evil.txt", 0o100644, b"pwned"), ("ok.txt", 0o100644, b"safe")])
    tp = tmp_path("rootfs_trav.cpio")
    open(tp, "wb").write(trav)
    out2 = tmp_path("rootfs_out_unsafe")
    jt = run_json("kernel_rootfs_scan.py", "--file", tp, "--out", out2)
    assert jt["ok"] and jt["extracted"]["skipped_unsafe"] >= 1, jt["extracted"]
    assert not os.path.exists(os.path.join(out2, "..", "evil.txt"))
    assert os.path.isfile(os.path.join(out2, "ok.txt"))
    # 非 cpio
    bad = tmp_path("notrootfs.bin")
    open(bad, "wb").write(b"just some bytes")
    jb = run_json("kernel_rootfs_scan.py", "--file", bad, expect=2)
    assert jb["ok"] is False and "cpio" in jb["error"], jb
    out = run("kernel_rootfs_scan.py", "--file", rf)
    assert "KernelRootfsScan" in out and "flag{b4_rootfs_scan_ok}" in out, out


def test_qemu_env_detection_and_explicit_override():
    j = run_json("kernel_qemu_env.py")
    assert j["ok"] and j["platform"] and "amd64" in j["binaries"] and "arm64" in j["binaries"], j
    assert isinstance(j["available"], bool) and j["accel"]["recommended"] in ("kvm", "hvf", "whpx", "tcg"), j
    fake = tmp_path("fakebin/qemu-system-x86_64.exe")
    open(fake, "wb").write(b"not-a-real-exe")
    je = run_json("kernel_qemu_env.py", "--qemu", fake, "--arch", "amd64")
    assert je["ok"] and je["explicit"]["resolved"] == os.path.abspath(fake), je
    out = run("kernel_qemu_env.py")
    assert "KernelQemuEnv" in out and "加速建议" in out, out


def test_qemu_launch_dry_run_scripts_and_protections():
    d = make_fixture_dir()
    out_dir = tmp_path("qemu_full")
    j = run_json("kernel_qemu_launch.py", "--target", d, "--out-dir", out_dir)
    assert j["ok"] and j["arch"] == "amd64", j
    assert j["kernel"]["path"].endswith("bzImage") and j["initrd"]["path"].endswith("rootfs.cpio.gz"), j
    assert j["cpu"] == "kvm64,+smep,+smap", j["cpu"]
    assert j["protections"] == {"kaslr": "on", "smep": "on", "smap": "on", "kpti": "on"}, j["protections"]
    assert "-initrd" in j["args"] and "-kernel" in j["args"] and "-nographic" in j["args"], j["args"]
    for k in ("sh", "ps1", "gdb", "launch_json"):
        p = j["script_abs"][k]
        assert os.path.isfile(p), (k, p)
    sh = open(j["script_abs"]["sh"], encoding="utf-8").read()
    assert "exec " in sh and "bzImage" in sh and "rootfs.cpio.gz" in sh, sh
    ps = open(j["script_abs"]["ps1"], encoding="utf-8-sig").read()
    assert "& " in ps and "bzImage" in ps, ps
    gdb = open(j["script_abs"]["gdb"], encoding="utf-8").read()
    assert "target remote :1234" in gdb and "symbol-file" in gdb, gdb
    lj = json.load(open(j["script_abs"]["launch_json"], encoding="utf-8"))
    assert lj["arch"] == "amd64" and lj["args"] == j["args"], lj
    assert j["run"] is None and not j["qemu_available"] or j["qemu_available"]
    assert "QEMU" in j["summary"], j["summary"]

    # 关保护 + 自定义 cmdline
    out2 = tmp_path("qemu_off")
    j2 = run_json("kernel_qemu_launch.py", "--target", d, "--out-dir", out2,
                  "--protections", "no-kaslr,no-smep,no-smap,no-kpti", "--append", "console=ttyS0")
    assert j2["ok"] and j2["cpu"] == "kvm64", j2["cpu"]
    assert j2["protections"] == {"kaslr": "off", "smep": "off", "smap": "off", "kpti": "off"}, j2["protections"]
    for tok in ("nokaslr", "nosmep", "nosmap", "pti=off"):
        assert tok in j2["append"].split(), (tok, j2["append"])

    # debug：-s -S + gdb
    out3 = tmp_path("qemu_debug")
    j3 = run_json("kernel_qemu_launch.py", "--target", d, "--out-dir", out3, "--protections", "debug")
    assert j3["ok"] and j3["debug"] is True and "-s" in j3["args"] and "-S" in j3["args"], j3["args"]

    # ext 磁盘镜像走 -drive，不走 -initrd
    d2 = os.path.join(TMP, "ext_chal")
    os.makedirs(d2, exist_ok=True)
    open(os.path.join(d2, "bzImage"), "wb").write(build_bzimage())
    ext = bytearray(8192)
    ext[1080:1082] = b"\x53\xef"
    open(os.path.join(d2, "rootfs.ext4"), "wb").write(ext)
    j4 = run_json("kernel_qemu_launch.py", "--target", d2, "--out-dir", tmp_path("qemu_ext"))
    assert j4["ok"] and j4["disk"] and j4["initrd"] is None, j4
    assert "-drive" in j4["args"] and "-initrd" not in j4["args"], j4["args"]
    assert "root=/dev/vda" in " ".join(j4["hints"]), j4["hints"]

    # 缺镜像 / 缺目标 / --run 无 QEMU
    empty = tmp_path("empty_dir")
    os.makedirs(empty, exist_ok=True)
    je = run_json("kernel_qemu_launch.py", "--target", empty, "--out-dir", tmp_path("qemu_empty"), expect=2)
    assert je["ok"] is False and "未找到内核镜像" in je["error"], je
    jm = run_json("kernel_qemu_launch.py", "--json", expect=2)
    assert jm["ok"] is False, jm
    out_run = tmp_path("qemu_run")
    jr = run_json("kernel_qemu_launch.py", "--target", d, "--out-dir", out_run, "--run", "--timeout", "1", expect=2)
    assert jr["ok"] is False and "QEMU" in jr["error"], jr
    assert os.path.isfile(os.path.join(out_run, "run.sh")), "即使 --run 失败也应生成脚本"
    out_text = run("kernel_qemu_launch.py", "--target", d, "--out-dir", tmp_path("qemu_text"))
    assert "KernelQemuLaunch" in out_text and "run.sh" in out_text, out_text

    # 用 .bat 假 QEMU 验证 --run 真实执行、boot 检测与 flag 提取
    fake = tmp_path("fake_qemu_run/qemu-system-x86_64.bat")
    open(fake, "w", encoding="utf-8").write(
        "@echo off\r\n"
        "@echo Linux version 6.1.0-fake (ctf@test) #1 SMP\r\n"
        "@echo Run /init as init process\r\n"
        "@echo flag{fake_qemu_run_ok}\r\n"
        "@exit /b 0\r\n"
    )
    run_out = tmp_path("qemu_run_ok")
    jok = run_json("kernel_qemu_launch.py", "--target", d, "--out-dir", run_out,
                   "--qemu", fake, "--run", "--timeout", "5")
    assert jok["ok"] and jok["qemu_available"] is True, jok
    r = jok["run"]
    assert r and r["executed"] and r["status"] == "exited" and r["boot_detected"] is True, r
    assert r["panic_detected"] is False and r["returncode"] == 0, r
    assert "flag{fake_qemu_run_ok}" in jok["flags"] or "flag{fake_qemu_run_ok}" in r["flags"], (jok["flags"], r)
    assert "Linux version 6.1.0-fake" in r["stdout_tail"], r["stdout_tail"]
    lj2 = json.load(open(os.path.join(run_out, "launch.json"), encoding="utf-8"))
    assert lj2.get("run", {}).get("status") == "exited", lj2.get("run")


def test_kernel_exp_template_routes_and_auto_choice():
    out = tmp_path("exp_mod")
    j = run_json("kernel_exp_template.py", "--out-dir", out)
    assert j["ok"] and j["route"] == "modprobe_path", j
    for k in ("exp_c", "makefile", "notes"):
        assert os.path.isfile(j["files"][k]), (k, j["files"])
    c = open(j["files"]["exp_c"], encoding="utf-8").read()
    assert "setup_modprobe_trigger" in c and "modprobe_path" in c and "int main(void)" in c, c[:500]
    assert "$(CC)" in open(j["files"]["makefile"], encoding="utf-8").read()
    assert "kernel_qemu_launch" in open(j["files"]["notes"], encoding="utf-8").read()

    jr = run_json("kernel_exp_template.py", "--route", "ret2usr", "--out-dir", tmp_path("exp_r2u"))
    assert jr["ok"] and jr["route"] == "ret2usr" and "win_callback" in open(jr["files"]["exp_c"], encoding="utf-8").read(), jr
    jc = run_json("kernel_exp_template.py", "--route", "commit_creds", "--out-dir", tmp_path("exp_creds"))
    assert jc["ok"] and "save_state" in open(jc["files"]["exp_c"], encoding="utf-8").read(), jc
    jcp = run_json("kernel_exp_template.py", "--route", "core_pattern", "--out-dir", tmp_path("exp_core"))
    assert jcp["ok"] and "core_pattern" in open(jcp["files"]["exp_c"], encoding="utf-8").read(), jcp

    jauto = run_json("kernel_exp_template.py", "--route", "auto", "--smep", "off", "--smap", "off", "--out-dir", tmp_path("exp_auto"))
    assert jauto["route"] == "ret2usr", jauto
    jumh = run_json("kernel_exp_template.py", "--route", "auto", "--smep", "on", "--smap", "on", "--static-umh", "on", "--out-dir", tmp_path("exp_umh"))
    assert jumh["route"] == "core_pattern", jumh
    jb = run_json("kernel_exp_template.py", "--route", "nope", expect=2)
    assert jb["ok"] is False and "不支持" in jb["error"], jb
    out_text = run("kernel_exp_template.py", "--out-dir", tmp_path("exp_text"))
    assert "KernelExpTemplate" in out_text and "modprobe_path" in out_text, out_text


def test_kernel_triage_kaslr_off_not_overridden():
    """回归：-append 里 kaslr=off 不能被后续 kaslr 前缀逻辑反判为开启（config 开启时 cmdline 仍应覆盖为 off）。"""
    d = tmp_path("kaslr_off_dir")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "bzImage"), "wb").write(build_bzimage())
    open(os.path.join(d, "kernel.config"), "w", encoding="utf-8").write("CONFIG_RANDOMIZE_BASE=y\n")
    open(os.path.join(d, "run.sh"), "w", encoding="utf-8").write(
        "qemu-system-x86_64 -kernel bzImage -append \"console=ttyS0 kaslr=off\"\n"
    )
    j = run_json("kernel_triage.py", "--target", d)
    assert j["protections"]["kaslr"] is False, j["protections"]
    assert j["cmdline"] == "console=ttyS0 kaslr=off", j["cmdline"]
    # 显式 kaslr=on 仍应覆盖 config 的关闭状态
    d2 = tmp_path("kaslr_on_dir")
    os.makedirs(d2, exist_ok=True)
    open(os.path.join(d2, "bzImage"), "wb").write(build_bzimage())
    open(os.path.join(d2, "kernel.config"), "w", encoding="utf-8").write("CONFIG_RANDOMIZE_BASE=n\n")
    open(os.path.join(d2, "run.sh"), "w", encoding="utf-8").write(
        "qemu-system-x86_64 -kernel bzImage -append \"kaslr=on\"\n"
    )
    j2 = run_json("kernel_triage.py", "--target", d2)
    assert j2["protections"]["kaslr"] is True, j2["protections"]


def test_rootfs_scan_rejects_absolute_cpio_members():
    """回归：绝对路径（/etc/evil、盘符路径）按文档拒绝，不静默去根后解包。"""
    raw = build_cpio([
        ("/etc/evil", 0o100644, b"abs-member"),
        ("C:/evil", 0o100644, b"drive-member"),
        ("ok.txt", 0o100644, b"safe"),
    ])
    p = tmp_path("rootfs_abs.cpio")
    open(p, "wb").write(raw)
    out = tmp_path("rootfs_abs_out")
    j = run_json("kernel_rootfs_scan.py", "--file", p, "--out", out)
    assert j["ok"] and j["extracted"]["count"] == 1, j["extracted"]
    assert j["extracted"]["skipped_unsafe"] >= 2, j["extracted"]
    assert not os.path.exists(os.path.join(out, "etc", "evil"))
    assert not os.path.exists(os.path.join(out, "C:", "evil"))
    assert os.path.isfile(os.path.join(out, "ok.txt"))
    assert any(e["path"] == "/etc/evil" for e in j["entries"]), j["entries"]


def test_custom_arch_maps_to_qemu_system_binary():
    """回归：自定义架构按 qemu-system-<arch> 生成二进制名，并支持 -machine virt。"""
    env = run_json("kernel_qemu_env.py", "--arch", "riscv64")
    assert env["ok"] and "riscv64" in env["binaries"], env
    assert os.path.basename(env["qemu_binary"]).startswith("qemu-system-riscv64"), env["qemu_binary"]
    d = tmp_path("custom_arch_dir")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "bzImage"), "wb").write(build_bzimage())
    j = run_json("kernel_qemu_launch.py", "--target", d, "--out-dir", tmp_path("custom_arch_out"), "--arch", "riscv64")
    assert j["ok"] and j["arch"] == "riscv64", j
    assert os.path.basename(j["args"][0]).startswith("qemu-system-riscv64"), j["args"][:2]
    assert "-machine" in j["args"] and "virt" in j["args"], j["args"]


def test_qemu_launch_nested_kernel_directory():
    """回归：题目根目录下子目录里的 kernel/rootfs/run.sh 也要被发现并解析相对路径。"""
    root = os.path.join(TMP, "nested_chal")
    nested = os.path.join(root, "challenge", "kernel")
    os.makedirs(nested, exist_ok=True)
    open(os.path.join(nested, "bzImage"), "wb").write(build_bzimage(b"6.1.0-nested"))
    open(os.path.join(nested, "rootfs.cpio"), "wb").write(
        build_cpio([("init", 0o100755, b"#!/bin/sh\n/bin/sh\n"), ("flag", 0o100644, b"flag{nested_ok}\n")])
    )
    open(os.path.join(nested, "run.sh"), "w", encoding="utf-8").write(
        "qemu-system-x86_64 -m 256M -kernel ./bzImage -initrd ./rootfs.cpio -append \"console=ttyS0 nested=1\" -nographic\n"
    )
    tj = run_json("kernel_triage.py", "--target", root)
    assert tj["ok"] and tj["kind"] == "kernel_bundle" and tj["kernel"]["version"] == "6.1.0-nested", tj["kernel"]
    out = tmp_path("nested_qemu_out")
    lj = run_json("kernel_qemu_launch.py", "--target", root, "--out-dir", out)
    assert lj["ok"], lj
    assert lj["kernel"]["path"].endswith(os.path.join("challenge", "kernel", "bzImage")), lj["kernel"]
    assert lj["initrd"]["path"].endswith(os.path.join("challenge", "kernel", "rootfs.cpio")), lj["initrd"]
    assert "nested=1" in lj["append"], lj["append"]
    assert lj["script"] and lj["script"].endswith(os.path.join("challenge", "kernel", "run.sh")), lj["script"]


def test_qemu_launch_gdb_symbol_path_with_spaces():
    """回归：题目路径含空格时 kernel.gdb 的 symbol-file 必须加引号并使用正斜杠。"""
    d = os.path.join(TMP, "gdb dir with space")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "bzImage"), "wb").write(build_bzimage())
    vmlinux = b"\x7fELF" + b"\x00" * 14 + (62).to_bytes(2, "little") + b"\x00" * 30
    vmlinux += b"Linux version 5.15.0-ctf (x@y) #1 SMP\n\x00"
    open(os.path.join(d, "vmlinux"), "wb").write(vmlinux)
    out = tmp_path("gdb_space_out")
    j = run_json("kernel_qemu_launch.py", "--target", d, "--out-dir", out)
    assert j["ok"], j
    gdb = open(j["script_abs"]["gdb"], encoding="utf-8").read()
    sym_lines = [ln for ln in gdb.splitlines() if ln.startswith("symbol-file")]
    assert len(sym_lines) == 1 and 'symbol-file "' in sym_lines[0], sym_lines
    assert "gdb dir with space/vmlinux\"" in sym_lines[0], sym_lines
    assert "\\" not in sym_lines[0], sym_lines


def test_qemu_launch_run_failure_sets_ok_false():
    """回归：--run 检测到 panic 或非零退出时必须 ok=false / 非零退出码，并给出准确提示。"""
    d = make_fixture_dir()
    fake = tmp_path("fake_panic/qemu-system-x86_64.bat")
    open(fake, "w", encoding="utf-8").write(
        "@echo off\r\n"
        "@echo Linux version 5.15.0-ctf (x@y) #1 SMP\r\n"
        "@echo Kernel panic - not syncing: VFS: Unable to mount root fs\r\n"
        "@exit /b 1\r\n"
    )
    j = run_json("kernel_qemu_launch.py", "--target", d, "--out-dir", tmp_path("qemu_panic_out"),
                 "--qemu", fake, "--run", "--timeout", "5", expect=1)
    assert j["ok"] is False and j["error"] and "panic" in j["error"].lower(), j
    r = j["run"]
    assert r and r["executed"] and r["status"] == "failed" and r["returncode"] == 1, r
    assert r["panic_detected"] is True and r["boot_detected"] is True, r
    assert any("Kernel panic" in h for h in j["hints"]), j["hints"]


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"FAIL {t.__name__}: {e}")
            import traceback
            traceback.print_exc()
    print(f"\n{len(tests) - failed} passed, {failed} failed, {len(tests)} total")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
