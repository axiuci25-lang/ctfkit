#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""secret_scan.py -- 在一个文件里找"可能有用"的敏感信息:flag、密钥、URL、IP、邮箱...

用法:
    python secret_scan.py 样本.bin
    python secret_scan.py 样本.bin -o 报告.txt
    python secret_scan.py 样本.bin --raw        # 把命中的上下文也打出来
"""

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")   # 防止输出 GBK 无法表示的字符时崩溃
except Exception:
    pass

import re
import sys

# (分类, 名字, 正则)  —— 正则都按 bytes 处理,所以写成 rb'' 形式
PATTERNS = [
    ("FLAG", "CTF flag", rb"(?<![A-Za-z0-9_{])[A-Za-z][A-Za-z0-9_]{1,15}\{[^}{\x00\r\n]{4,200}\}"),
    ("KEY", "PEM 私钥", rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("KEY", "AWS AccessKey", rb"AKIA[0-9A-Z]{16}"),
    ("KEY", "疑似硬编码口令", rb"(?i)(password|passwd|pwd|secret|token)\s*[=:]\s*[\x20-\x7e]{4,60}"),
    ("NET", "URL", rb"https?://[\x21-\x7e]{4,200}"),
    ("NET", "IPv4", rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    ("NET", "邮箱", rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ("HOST", "Windows 路径", rb"[A-Za-z]:\\[\\A-Za-z0-9 _.-]{3,120}"),
    ("HOST", "注册表键", rb"HK(?:EY|LM)[A-Za-z_\\]{4,120}"),
    ("HOST", "域名", rb"\b(?:[a-z0-9-]+\.){1,4}(?:com|net|org|cn|io|xyz|top|ru)\b"),
    ("CODE", "DLL 名", rb"[A-Za-z0-9_]{3,40}\.dll"),
    ("CODE", "Base64 长串", rb"[A-Za-z0-9+/]{40,}={0,2}"),
    ("CODE", "可疑 shell 命令", rb"(?i)(powershell|cmd\.exe|/bin/sh|wget|curl|nc -e)[\x20-\x7e]{0,80}"),
]


def context(data, off, ln, radius=24):
    a = max(0, off - radius)
    b = min(len(data), off + ln + radius)
    return data[a:b].decode("latin-1", "replace").replace("\n", " ").replace("\r", " ")


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    path = args[0]
    data = open(path, "rb").read()
    show_raw = "--raw" in args
    outp = None
    if "-o" in args:
        i = args.index("-o")
        if i + 1 < len(args):
            outp = args[i + 1]

    lines = []
    counts = {}
    for cat, name, pat in PATTERNS:
        hits = []
        for m in re.finditer(pat, data):
            hits.append((m.start(), m.group(0)))
        if not hits:
            continue
        counts[name] = len(hits)
        lines.append("\n=== [%s] %s  命中 %d 处 ===" % (cat, name, len(hits)))
        for off, val in hits[:200]:
            try:
                shown = val.decode("utf-8", "replace")
            except Exception:
                shown = val.decode("latin-1", "replace")
            lines.append("0x%08X  %s" % (off, shown))
            if show_raw:
                lines.append("          ... %s ..." % context(data, off, len(val)))
        if len(hits) > 200:
            lines.append("  (只显示前 200 条)")

    text = "\n".join(lines) if lines else "(没有命中任何规则,换个思路:先跑 strings_scan.py)"
    if outp:
        open(outp, "wb").write(text.encode("utf-8"))
        print("已写入", outp)
    else:
        print(text)
    print("\n---- 统计 ----")
    for k, v in counts.items():
        print("%-20s %d" % (k, v))


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
