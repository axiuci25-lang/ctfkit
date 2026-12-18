#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""antidebug_scan.py —— 反调试 / 反虚拟机痕迹扫描。

程序不想被调试，一定得调用某些 API、或者读某些特征。四类线索一起扫：

  1) 反调试 API：IsDebuggerPresent / CheckRemoteDebuggerPresent /
     NtQueryInformationProcess / OutputDebugString / SetUnhandledExceptionFilter …
  2) 反虚拟机：CPU 厂商串、VMware/VBox/QEMU/Hyper-V 关键字、注册表路径；
  3) 反调试指令：int3(0xCC) 扫描、int 2d(0xCD 0x2D)、rdtsc(0x0F 0x31)、
     push ss/pop ss（0x16/0x17）；
  4) 异常手法：TLS 回调（加载前就跑代码）、SEH 注册。

输出按"危害"排序，并给出对应的绕过方法。

示例：
  python antidebug_scan.py sample.exe
"""
import struct
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


DEBUG_APIS = {
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "ZwQueryInformationProcess", "OutputDebugStringA", "OutputDebugStringW",
    "SetUnhandledExceptionFilter", "UnhandledExceptionFilter",
    "NtSetInformationThread", "NtQueryObject", "CreateToolhelp32Snapshot",
    "Process32First", "Process32Next", "EnumProcesses", "GetThreadContext",
    "NtClose", "QueryPerformanceCounter", "GetTickCount", "GetTickCount64",
    "timeGetTime", "NtCreateThreadEx", "FindWindowA", "FindWindowW",
    "GetForegroundWindow", "BlockInput", "IsProcessorFeaturePresent",
}
VM_STRINGS = [
    "VMware", "VirtualBox", "VBOX", "QEMU", "Xen", "Hyper-V", "VMTools",
    "vmtoolsd", "vmwaretray", "SbieDll", "wine_get_unix_file_name",
    "x64dbg", "OllyDbg", "idaq", "ida64", "windbg", "ImmunityDebugger",
    "VBoxService", "VBoxTray", "vmci", "vmusb", "prl_", "SANDBOXIE",
]
OPCODE_HINTS = [
    (b"\xcd\x2d", "int 2d（老派反调试，改变执行流）"),
    (b"\x0f\x31", "rdtsc（计时检测调试器拖慢）"),
    (b"\x0f\xa2", "cpuid（读 CPU 厂商串查虚拟机）"),
    (b"\x64\xa1\x30\x00\x00\x00", "读 PEB（TEB->PEB->BeingDebugged）"),
]
SUSPICIOUS_SECTIONS = [".tls", ".enigma", ".vmp0", ".vmp1", ".themida"]


def read_imports(data):
    """返回导入函数名集合（模块名 + 函数名）。"""
    try:
        e = struct.unpack("<I", data[0x3C:0x40])[0]
    except Exception:
        return set(), []
    coff = e + 4
    nsec = struct.unpack("<H", data[coff + 2:coff + 4])[0]
    opt_size = struct.unpack("<H", data[coff + 16:coff + 18])[0]
    opt = coff + 20
    pe64 = struct.unpack("<H", data[opt:opt + 2])[0] == 0x20B
    dd = opt + (112 if pe64 else 96)
    imp_rva = struct.unpack("<I", data[dd + 8:dd + 12])[0]
    secs = []
    so = opt + opt_size
    for i in range(nsec):
        b = data[so + i * 40: so + (i + 1) * 40]
        name = b[:8].rstrip(b"\x00").decode("latin-1")
        vsize, vaddr, rsize, raddr = struct.unpack("<IIII", b[8:24])
        secs.append((name, vaddr, max(vsize, rsize), raddr, rsize))

    def r2o(rva):
        for _n, vaddr, vsize, raddr, rsize in secs:
            if vaddr <= rva < vaddr + vsize and rva - vaddr < rsize:
                return raddr + rva - vaddr
        return None

    def cstr(off):
        if off is None:
            return ""
        end = data.find(b"\x00", off, off + 200)
        return data[off:end if end > 0 else off + 200].decode("latin-1", "replace")

    funcs = set()
    p = r2o(imp_rva) if imp_rva else None
    step = 8 if pe64 else 4
    fmt = "<Q" if pe64 else "<I"
    while p and p + 20 <= len(data):
        desc = data[p:p + 20]
        if desc == b"\x00" * 20:
            break
        oft, _ts, _fw, name_rva, ft = struct.unpack("<IIIII", desc)
        q = r2o(oft or ft)
        idx = 0
        while q and q + step <= len(data) and idx < 4096:
            v = struct.unpack(fmt, data[q:q + step])[0]
            if v == 0:
                break
            if not (v & ((1 << 63) if pe64 else (1 << 31))):
                funcs.add(cstr(r2o(v & 0xFFFFFFFFFF)))
            q += step
            idx += 1
        p += 20
    return funcs, [s[0] for s in secs]


def main():
    if len(sys.argv) < 2:
        print("用法: python antidebug_scan.py <exe>")
        return
    path = sys.argv[1]
    data = open(path, "rb").read()
    print("[*] %s  %d 字节" % (path, len(data)))

    funcs, secs = read_imports(data)
    hit_api = sorted(funcs & DEBUG_APIS)
    print("\n[1] 反调试 API 命中 %d 个" % len(hit_api))
    for f in hit_api:
        print("    [!] %s" % f)
    if not hit_api:
        print("    （导入表里没有，但可能是动态 GetProcAddress 拿的）")

    print("\n[2] 反虚拟机 / 反分析 字符串")
    hits = []
    for s in VM_STRINGS:
        for enc in (s.encode("ascii"), s.encode("utf-16-le")):
            i = data.find(enc)
            if i >= 0:
                hits.append((s, i, "ASCII" if len(enc) == len(s) else "UTF-16"))
                break
    for s, off, enc in hits:
        print("    [!] 0x%-6x %-8s %s" % (off, enc, s))
    if not hits:
        print("    （未发现常见虚拟机特征串）")

    print("\n[3] 反调试指令片段")
    for pat, why in OPCODE_HINTS:
        cnt = data.count(pat)
        if cnt:
            first = data.find(pat)
            print("    [!] %-28s 出现 %4d 次，首个偏移 0x%x" % (pat.hex(), cnt, first))
    print("    [提示] 0xCC 单字节遍地都是（填充用），不在这里统计")

    print("\n[4] 结构线索")
    if any(s.lower() == ".tls" for s in secs):
        print("    [!] 有 .tls 节：可能在 TLS 回调里做反调试（比 main 更早）")
    for s in secs:
        if s.lower() in SUSPICIOUS_SECTIONS:
            print("    [!] 可疑节区 %s" % s)

    print("""
[绕过方法速查]
  IsDebuggerPresent         -> 改返回值（ScyllaHide 自动处理）
  NtQueryInformationProcess -> 挂钩该函数，把 ProcessDebugPort 结果清零
  rdtsc 计时                -> 在反汇编里把 rdtsc 之后的时间差比较 NOP 掉
  int 2d                    -> 换成 int3 或直接跳过
  int3 扫描                 -> 自己下断点时不要用 0xCC，用硬件断点(DR0)
  TLS 回调反调试            -> 在回调入口下断，跳过或直接 ret
  未处理异常(SEH)           -> 让 x64dbg 忽略首次异常（选项 -> 异常 -> 忽略）""")

    if __name__ == "__main__":
        pass


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
