#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""yara_gen.py —— 从样本自动生成 YARA 规则。

用途：分析完一个样本，把"它的独特之处"固化成规则，
下次拿到同类样本可以直接命中（而不是重新分析一遍）。

挑特征的原则（脚本已按这个打分）：
  * 越长越好（短串误报率高）；
  * 越"不常见"越好（含路径、URL、错误提示、注册表键的最值钱）；
  * 优先选代码里的常量字符串，其次选文件头附近的字节序列。

示例：
  python yara_gen.py sample.exe --name Trojan_Fake_2026
  python yara_gen.py sample.exe --name X --hex "4d 5a 90 00 03" --out x.yar
"""
import hashlib
import re
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


GOOD_WORDS = ["http", "https", "\\\\", ".dll", ".exe", "flag", "error", "fail",
              "invalid", "password", "token", "key", "cmd", "powershell",
              "reg", "HKEY", "SOFTWARE", "AppData", "Temp"]
NOISE = ["Microsoft", "Corporation", "Rich", "This program cannot", "kernel32.dll",
         "user32.dll", "msvcrt.dll", "api-ms-win"]


def plausible(t):
    """判断这个字符串像不像"人写的"，过滤字符表、二进制噪声。"""
    if "abcdefghijklmnop" in t or "ABCDEFGHIJKLMNOP" in t:
        return False
    ok = sum(1 for c in t if c.isalnum() or c in " ._-:/\\()[]{}%$#@!?+=,;'*")
    return ok / float(len(t)) > 0.85


def strings_of(data, minlen=6, maxn=4000):
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data):
        s = m.group()
        if len(s) > 200:
            continue
        t = s.decode("ascii", "replace")
        if any(n in t for n in NOISE):
            continue
        # 过滤字符表 / 压缩数据等低信噪比串：字母数字占比太低就不要
        if not plausible(t):
            continue
        out.append((m.start(), t))
        if len(out) >= maxn:
            break
    return out


def score(t):
    sc = len(t) * 0.5
    low = t.lower()
    for w in GOOD_WORDS:
        if w in low:
            sc += 6
    if re.search(r"[A-Za-z]:\\\\", t):
        sc += 8
    return sc


def esc(t):
    return t.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t")


def main():
    if len(sys.argv) < 2:
        print("用法: python yara_gen.py <样本> --name 规则名 [--out 文件.yar]")
        return
    path = sys.argv[1]
    data = open(path, "rb").read()
    name = "gensample"
    if "--name" in sys.argv:
        name = sys.argv[sys.argv.index("--name") + 1]
    hexpat = None
    if "--hex" in sys.argv:
        hexpat = sys.argv[sys.argv.index("--hex") + 1]

    items = sorted(strings_of(data), key=lambda x: -score(x[1]))[:12]
    md5 = hashlib.md5(data).hexdigest()
    sha = hashlib.sha256(data).hexdigest()

    lines = []
    lines.append("/* 由 yara_gen.py 自动生成")
    lines.append("   样本: %s" % path.split("/")[-1].split("\\")[-1])
    lines.append("   大小: %d 字节" % len(data))
    lines.append("   MD5 : %s" % md5)
    lines.append("   SHA256: %s" % sha)
    lines.append("   生成后请人工删掉误报率高的字符串（尤其是系统库名）")
    lines.append("*/")
    lines.append("")
    lines.append("rule %s" % name)
    lines.append("{")
    lines.append("    meta:")
    lines.append('        author      = "reverse-kit"')
    lines.append('        description = "自动生成，需人工复核"')
    lines.append('        sha256      = "%s"' % sha)
    lines.append('        sample_size = %d' % len(data))
    lines.append("")
    lines.append("    strings:")
    for i, (off, t) in enumerate(items):
        lines.append('        $s%d = "%s"   // off 0x%x' % (i, esc(t), off))
    if hexpat:
        lines.append('        $h0 = { %s }' % hexpat)
    lines.append("")
    lines.append("    condition:")
    need = max(3, len(items) // 2)
    cond = ["2 of ($s*)"]
    if hexpat:
        cond.append("$h0")
    lines.append("        uint16(0) == 0x5A4D and" if data[:2] == b"MZ" else "        true and")
    lines.append("        " + " and ".join(cond) + " and filesize < %d" % (len(data) * 4))
    lines.append("}")

    text = "\n".join(lines)
    out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else name + ".yar"
    open(out, "w", encoding="utf-8").write(text)
    print(text)
    print("\n[+] 规则写入 %s（建议再用 15_yara/rule_lint.py 检查一遍）" % out)


if __name__ == "__main__":
    main()
