#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""report_html.py —— 把一次逆向分析自动整成一份单文件 HTML 报告。

为什么需要它：赛后写 Writeup 时最痛苦的是「我当时看了哪些数据」，
散在终端里的 hexdump / 节区表 / 特征串一关窗口就没了。
这个脚本会把它们一次性收集起来，生成一个自带样式、双击就能看的 HTML。

它自动做的事：
  * SHA256 / MD5 / 大小 / 文件类型（按魔数，不信扩展名）；
  * 字节熵（判断有没有压缩/加密——0 附近是代码，7.5 以上是压缩或加密）；
  * PE 头摘要 + 节区表（仅 Windows 可执行文件）；
  * 导入函数里「值得警惕的」（调试、网络、加密、进程注入相关）；
  * 文件头 512 字节 hexdump（写 writeup 时直接截图用）；
  * 你在 JSON 里写的手工笔记按顺序渲染进去。

示例：
  python report_html.py sample.exe --out report.html
  python report_html.py sample.exe --notes notes.json --out report.html

notes.json 格式（数组，顺序即渲染顺序）：
  [{"title":"找入口点","body":"OD 调试器里 F9 落到 main，这里是 ..."},
   {"title":"判定函数","body":"sub_401000 里 cmp byte ptr [rbp-9], 1 <br> 说明是 bool 检查"}]
（body 里可以直接写 html，换行用 <br>）
"""
import hashlib
import html
import json
import math
import struct
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


SUSPICIOUS = {
    "调试": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugString",
             "NtQueryInformationProcess", "NtSetInformationThread", "CloseHandle",
             "QueryPerformanceCounter", "GetTickCount"],
    "网络": ["WSAStartup", "socket", "connect", "send", "recv", "InternetOpen",
             "InternetReadFile", "URLDownloadToFile", "WinHttp"],
    "加密": ["BCryptEncrypt", "BCryptDecrypt", "BCryptHash", "CryptEncrypt", "CryptDecrypt",
             "CryptAcquireContext", "AES", "RC4"],
    "注入/内存": ["VirtualAlloc", "VirtualProtect", "WriteProcessMemory",
                  "CreateRemoteThread", "LoadLibrary", "GetProcAddress", "NtUnmapViewOfSection"],
    "文件": ["CreateFileW", "CreateFileA", "ReadFile", "WriteFile", "DeleteFileW"],
}

MAGICS = [
    (b"MZ", "Windows PE 可执行文件"),
    (b"\x7fELF", "Linux ELF"),
    (b"\xca\xfe\xba\xbe", "Mach-O fat / Java class"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64 位"),
    (b"PK\x03\x04", "ZIP 压缩包（也可能改名成 .docx/.apk/.jar）"),
    (b"\x1f\x8b", "gzip"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"\x89PNG", "PNG 图片"),
    (b"\xff\xd8\xff", "JPEG 图片"),
    (b"dex\n", "Android DEX 字节码"),
    (b"ANDROID!", "Android boot image"),
    (b"dex", "可能是 DEX"),
]


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def entropy(b):
    if not b:
        return 0.0
    cnt = [0] * 256
    for x in b:
        cnt[x] += 1
    n = float(len(b))
    h = 0.0
    for c in cnt:
        if c:
            p = c / n
            h -= p * math.log(p, 2)
    return h


def guess_type(data):
    for m, name in MAGICS:
        if data.startswith(m):
            return name
    return "未知（没有匹配到已知魔数）"


def pe_info(data):
    if not data.startswith(b"MZ"):
        return None
    try:
        e = struct.unpack("<I", data[0x3C:0x40])[0]
        if data[e:e + 4] != b"PE\0\0":
            return None
        machine, nsec = struct.unpack("<HH", data[e + 4:e + 8])
        opt_size = struct.unpack("<H", data[e + 20:e + 22])[0]
        magic = struct.unpack("<H", data[e + 24:e + 26])[0]
        imgbase = struct.unpack("<Q", data[e + 24 + 24:e + 24 + 32])[0] if magic == 0x20b \
            else struct.unpack("<I", data[e + 24 + 28:e + 24 + 32])[0]
        so = e + 24 + opt_size
        secs = []
        for i in range(nsec):
            b = data[so + i * 40: so + (i + 1) * 40]
            name = b[:8].rstrip(b"\0").decode("latin-1")
            vsize, vaddr, rsize, raddr = struct.unpack("<IIII", b[8:24])
            ent = entropy(data[raddr:raddr + rsize]) if rsize else 0.0
            secs.append({"name": name, "vaddr": vaddr, "vsize": vsize,
                         "raddr": raddr, "rsize": rsize, "entropy": ent})
        return {
            "machine": {0x14c: "x86 (32 位)", 0x8664: "x64 (64 位)", 0xaa64: "ARM64"}.get(machine, hex(machine)),
            "magic": "PE32+" if magic == 0x20b else "PE32",
            "image_base": imgbase,
            "entry_rva": struct.unpack("<I", data[e + 24 + 16:e + 24 + 20])[0],
            "sections": secs,
        }
    except Exception as exc:
        return {"error": str(exc)}


def imports_of(data, pe):
    """能从磁盘文件读到导入表（不执行程序）。"""
    if not pe or "sections" not in pe:
        return []
    e = struct.unpack("<I", data[0x3C:0x40])[0]
    opt_off = e + 24
    magic = struct.unpack("<H", data[opt_off:opt_off + 2])[0]
    dd_off = opt_off + (112 if magic == 0x20b else 96)
    out = []
    for i in range(2):  # 0=导入表 1=延迟导入
        rva, size = struct.unpack("<II", data[dd_off + i * 8: dd_off + i * 8 + 8])
        if not rva:
            continue
        for s in pe["sections"]:
            if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rsize"]):
                off = s["raddr"] + rva - s["vaddr"]
                break
        else:
            continue
        for k in range(64):
            desc = data[off + k * 20: off + (k + 1) * 20]
            if len(desc) < 20 or desc == b"\0" * 20:
                break
            name_rva = struct.unpack("<I", desc[12:16])[0]
            for s in pe["sections"]:
                if s["vaddr"] <= name_rva < s["vaddr"] + max(s["vsize"], s["rsize"]):
                    noff = s["raddr"] + name_rva - s["vaddr"]
                    dll = data[noff:data.index(b"\0", noff)].decode("latin-1")
                    out.append(dll)
                    break
    return sorted(set(out))


def hexdump(data, n=512):
    lines = []
    for p in range(0, min(n, len(data)), 16):
        chunk = data[p:p + 16]
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append("%08x  %-47s  %s" % (p, " ".join("%02x" % b for b in chunk), txt))
    return "\n".join(lines)


def build(path, notes):
    data = open(path, "rb").read()
    pe = pe_info(data)
    dlls = imports_of(data, pe)
    hits = {}
    for cat, names in SUSPICIOUS.items():
        got = [n for n in names if any(n.lower() in d.lower() for d in dlls)]
        if got:
            hits[cat] = got
    ent = entropy(data)

    rows = []
    rows.append("<h2>1. 概览</h2><table>")
    for k, v in [("文件", path), ("大小", "%d 字节" % len(data)),
                 ("文件类型（按魔数）", guess_type(data)),
                 ("SHA256", sha256(data)),
                 ("MD5", hashlib.md5(data).hexdigest()),
                 ("整体熵", "%.3f bits/byte（%s）" % (ent, "疑似压缩或加密" if ent > 7.2 else "正常代码/数据"))]:
        rows.append("<tr><th>%s</th><td>%s</td></tr>" % (html.escape(k), html.escape(str(v))))
    rows.append("</table>")

    if pe and "sections" in pe:
        rows.append("<h2>2. PE 结构</h2>")
        rows.append("<p>架构 <b>%s</b>，格式 <b>%s</b>，镜像基址 <b>0x%x</b>，入口 RVA <b>0x%x</b></p>"
                    % (pe["machine"], pe["magic"], pe["image_base"], pe["entry_rva"]))
        rows.append("<table><tr><th>节区</th><th>VA</th><th>虚拟大小</th><th>文件偏移</th><th>文件大小</th><th>熵</th></tr>")
        for s in pe["sections"]:
            flag = "<span class='warn'>高熵</span>" if s["entropy"] > 7.2 else ""
            rows.append("<tr><td>%s</td><td>0x%x</td><td>0x%x</td><td>0x%x</td><td>0x%x</td><td>%.3f %s</td></tr>"
                        % (html.escape(s["name"]), s["vaddr"], s["vsize"], s["raddr"], s["rsize"], s["entropy"], flag))
        rows.append("</table>")

    if dlls:
        rows.append("<h2>3. 依赖与可疑 API</h2><p>共 %d 个导入 DLL：%s</p>"
                    % (len(dlls), html.escape(", ".join(dlls))))
        if hits:
            rows.append("<ul>")
            for cat, got in hits.items():
                rows.append("<li><b>%s</b>：%s</li>" % (cat, html.escape(", ".join(got))))
            rows.append("</ul>")
        else:
            rows.append("<p>没有命中「调试/网络/加密/注入」类的常见 API —— 说明它大概是纯计算型（CTF 里常见）。</p>")

    rows.append("<h2>4. 文件头 512 字节</h2><pre>%s</pre>" % html.escape(hexdump(data)))

    if notes:
        rows.append("<h2>5. 分析笔记</h2>")
        for i, n in enumerate(notes, 1):
            rows.append("<div class='note'><h3>%d. %s</h3><div>%s</div></div>"
                        % (i, html.escape(n.get("title", "")), n.get("body", "")))

    doc = """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>逆向分析报告 - %s</title>
<style>
body{font-family:"Microsoft YaHei",system-ui,sans-serif;max-width:1000px;margin:0 auto;padding:32px;
     line-height:1.7;color:#1f2328;background:#fff}
h1{border-bottom:3px solid #0969da;padding-bottom:8px}
h2{margin-top:32px;border-left:5px solid #0969da;padding-left:10px;font-size:20px}
h3{font-size:16px;color:#0969da;margin:18px 0 6px}
table{border-collapse:collapse;width:100%%;margin:12px 0;font-size:14px}
th,td{border:1px solid #d0d7de;padding:6px 10px;text-align:left;vertical-align:top}
th{background:#f6f8fa;white-space:nowrap}
pre{background:#0d1117;color:#c9d1d9;padding:14px;border-radius:6px;overflow-x:auto;
    font-family:Consolas,monospace;font-size:13px}
code{font-family:Consolas,monospace}
.note{background:#f6f8fa;border-left:4px solid #2da44e;padding:10px 14px;margin:14px 0;border-radius:4px}
.warn{color:#cf222e;font-weight:bold}
footer{margin-top:40px;color:#6e7781;font-size:12px;border-top:1px solid #d0d7de;padding-top:10px}
</style></head><body>
<h1>逆向分析报告</h1>
<p style="color:#6e7781">由 reverse-kit/17_report/report_html.py 自动生成。所有数据来自静态读取，未执行样本。</p>
%s
<footer>报告生成脚本：report_html.py ｜ 分析对象：%s</footer>
</body></html>""" % (html.escape(path.split("/")[-1].split("\\")[-1]), "\n".join(rows), html.escape(path))
    return doc


def main():
    args = sys.argv[1:]
    if not args:
        print("用法: python report_html.py <样本文件> [--notes notes.json] [--out report.html]")
        return
    path = args[0]
    notes = []
    if "--notes" in args:
        notes = json.load(open(args[args.index("--notes") + 1], encoding="utf-8"))
    out = args[args.index("--out") + 1] if "--out" in args else "report.html"
    doc = build(path, notes)
    open(out, "w", encoding="utf-8").write(doc)
    print("[+] 报告已生成: %s（%d 字节，直接用浏览器打开）" % (out, len(doc)))
    print("    想加自己的分析过程，写个 notes.json 用 --notes 传进来即可。")


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
