#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""upx_helper.py —— UPX 定位 + 一键脱壳尝试。

做三件事：
  1) 找到 UPX 头（UPX! 魔数）在文件里的位置，并解析它的版本与压缩参数；
  2) 如果本机有 upx 可执行文件，就在**副本**上试 upx -d（原件绝不动）；
  3) 头部被改过（--force 压缩 / 手改魔数）时，打印手工脱壳步骤。

示例：
  python upx_helper.py sample.exe
  python upx_helper.py sample.exe --upx "C:/tools/upx.exe"
"""
import os
import shutil
import struct
import subprocess
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


CANDIDATES = ["upx", "upx.exe", "C:/tools/upx.exe", "C:/Program Files/upx/upx.exe"]


def find_upx(explicit=None):
    if explicit:
        return explicit if os.path.exists(explicit) else None
    for c in CANDIDATES:
        p = shutil.which(c) or (c if os.path.exists(c) else None)
        if p:
            return p
    return None


def scan_upx(data):
    """返回所有 UPX! 头的位置与版本信息。"""
    out = []
    p = 0
    while True:
        p = data.find(b"UPX!", p)
        if p < 0:
            break
        ver = data[p + 4]
        fmt = data[p + 5]
        method = data[p + 6]
        level = data[p + 7]
        out.append({"off": p, "version": ver, "format": fmt,
                    "method": method, "level": level})
        p += 4
    return out


def section_names(data):
    """轻量读节区名，只为了看是不是 UPX0/UPX1。"""
    try:
        e = struct.unpack("<I", data[0x3C:0x40])[0]
        coff = e + 4
        nsec = struct.unpack("<H", data[coff + 2:coff + 4])[0]
        opt_size = struct.unpack("<H", data[coff + 16:coff + 18])[0]
        so = coff + 20 + opt_size
        names = []
        for i in range(nsec):
            b = data[so + i * 40: so + i * 40 + 8]
            names.append(b.rstrip(b"\x00").decode("latin-1"))
        return names
    except Exception:
        return []


def main():
    if len(sys.argv) < 2:
        print("用法: python upx_helper.py <文件> [--upx 路径] [--do-unpack]")
        return
    path = sys.argv[1]
    data = open(path, "rb").read()
    print("[*] %s  %d 字节" % (path, len(data)))

    names = section_names(data)
    upx_secs = [n for n in names if n.upper().startswith("UPX")]
    print("\n[节区] %s" % (", ".join(names) if names else "(读不到)"))
    if upx_secs:
        print("    [!] 发现 UPX 节区: %s" % ", ".join(upx_secs))

    hdrs = scan_upx(data)
    if hdrs:
        print("\n[UPX 头] 找到 %d 处" % len(hdrs))
        for h in hdrs:
            print("    偏移 0x%x  版本=%d  格式=%d  压缩方法=%d  压缩级别=%d"
                  % (h["off"], h["version"], h["format"], h["method"], h["level"]))
            print("    对应 RVA = 0x%x（这是典型的 UPX0/UPX1 头）" % h["off"])
        print("    [解读] 版本 13 常见于 upx 3.x；方法 2/3 表示 LZMA/NRV")
    else:
        print("\n[UPX 头] 未找到 UPX! 魔数")
        if upx_secs:
            print("    [!] 但节区名是 UPX，说明魔数被改过 —— 典型 --force 或手改")
            print("    修法：把节区里那个被改掉的 4 字节改回 'UPX!'，再试 upx -d")
        else:
            print("    大概率不是 UPX，回去看 12_unpack/packer_id.py 的结论")

    upx = find_upx(sys.argv[sys.argv.index("--upx") + 1] if "--upx" in sys.argv else None)
    print("\n[本机 upx] %s" % (upx or "未找到（只做离线分析，不做脱壳）"))

    if upx and hdrs:
        out = path + ".unpacked.exe"
        if os.path.exists(out):
            print("    [!] %s 已存在，先删掉再跑，避免覆盖" % out)
        else:
            shutil.copyfile(path, out)
            print("    副本 -> %s" % out)
            r = subprocess.run([upx, "-d", out], capture_output=True, timeout=120)
            print("    upx -d 返回码 %d" % r.returncode)
            print((r.stdout or b"").decode("utf-8", "replace")[-500:])
            if r.returncode != 0:
                print((r.stderr or b"").decode("utf-8", "replace")[-500:])
            if r.returncode == 0:
                print("    [+] 脱壳成功：%s" % out)

    print("""
[手工脱壳步骤（upx -d 失败时）]
  1. 用 x64dbg 打开，停在入口点（UPX 的入口通常是一段 pushad 或直接 jmp）；
  2. F9 运行到 OEP 之前：典型特征是一段大跳转后代码熵明显下降，
     或者看到 call [导入函数] —— 说明解压完成；
  3. 在 OEP 处下断，dump 整个进程内存（插件 Scylla / OllyDumpEx）；
  4. 用 Scylla 的 IAT Autosearch + Get Imports 重建导入表，Fix Dump；
  5. 如果 dump 出来打不开，多半是节区对齐（Raw/VA）没改对，
     把每个节的 SizeOfRawData 与 VirtualSize 对齐成 0x200 / 0x1000 再试。

[注意] upx -d 只是在副本上操作，原始文件全程只读，不会被改坏。""")


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
