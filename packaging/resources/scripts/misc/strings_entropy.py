#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""strings_entropy.py — 字符串提取 + 熵分析（CTFkit · Misc 首批 5 个原创示范之一）

功能：
  * 计算整个文件的香农熵（0~8 bit/byte）并给判读（>7.5 高熵：加密/压缩/加壳；<4 低熵：文本/代码）；
  * 找高熵区段（按 256 字节分块，列出熵最高的 3 块及偏移）；
  * 提取 ASCII 字符串（可按 --min-len 调整）与 UTF-16LE 宽字符串，标出 flag / URL / 密钥样式线索。

用法示例：
    python scripts/misc/strings_entropy.py --file mystery.bin
    python scripts/misc/strings_entropy.py --file pack.exe --min-len 6
    python scripts/misc/strings_entropy.py --file mystery.bin --json
"""
import argparse
import json
import math
import os
import re
import sys
from collections import Counter

FLAG_RE = re.compile(r"(flag|ctf|ctfshow|isctf|jxq|nssctf|hitcon|actf)\{[^}\r\n]{1,200}\}", re.I)
CLUE_RE = re.compile(r"(flag|ctf|key|secret|token|pass|admin|http[s]?://|BEGIN [A-Z ]*KEY)", re.I)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def extract_ascii(data: bytes, min_len: int):
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        out.append({"offset": m.start(), "kind": "ascii", "text": m.group(0).decode("ascii")})
    return out


def extract_utf16le(data: bytes, min_len: int):
    out = []
    pat = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    for m in pat.finditer(data):
        out.append({"offset": m.start(), "kind": "utf16le", "text": m.group(0).decode("utf-16le", "replace")})
    return out


def main():
    ap = argparse.ArgumentParser(description="字符串提取 + 熵分析（ASCII / UTF-16LE / 256 字节分块高熵区段）",
                                 epilog="示例: strings_entropy.py --file mystery.bin --min-len 4")
    ap.add_argument("--file", required=True, help="要分析的文件路径")
    ap.add_argument("--min-len", type=int, default=4, help="最短字符串长度（默认 4）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if not os.path.isfile(a.file):
        print("[!] 文件不存在: %s" % a.file, file=sys.stderr)
        return 2
    data = open(a.file, "rb").read()
    min_len = max(1, a.min_len)
    H = entropy(data)

    if H >= 7.5:
        verdict = "高熵：疑似加密 / 压缩 / 加壳（或本身是随机数据）"
    elif H >= 6.0:
        verdict = "中等偏高：可能是压缩数据、机器码或混合内容"
    elif H >= 4.0:
        verdict = "中等：混合文本/二进制"
    else:
        verdict = "低熵：文本 / 代码 / 结构重复度高的数据"

    lines = ["[文件] %s（%d 字节）" % (os.path.basename(a.file), len(data)),
             "[熵] %.4f bit/byte → %s" % (H, verdict)]

    # 256 字节分块，Top3 高熵块
    blocks = []
    for off in range(0, len(data) - 255, 256):
        blocks.append((entropy(data[off:off + 256]), off))
    blocks.sort(key=lambda x: -x[0])
    top_blocks = [{"offset": off, "entropy": round(h, 3)} for h, off in blocks[:3]]
    if top_blocks:
        lines.append("[高熵块 Top3（256B）] " + "  ".join("0x%x:%.2f" % (b["offset"], b["entropy"]) for b in top_blocks))

    strings = extract_ascii(data, min_len) + extract_utf16le(data, min_len)
    strings.sort(key=lambda s: s["offset"])
    clues = [s for s in strings if CLUE_RE.search(s["text"])]
    flags = []
    for s in strings:  # 只取 flag{...} 本身（字符串里前后可能粘着别的字符）
        flags.extend(m.group(0) for m in FLAG_RE.finditer(s["text"]))

    lines.append("[字符串] 共 %d 条（ascii + utf16le，最短 %d）：" % (len(strings), min_len))
    for s in strings[:40]:
        star = "  ★ 线索" if CLUE_RE.search(s["text"]) else ""
        lines.append("  0x%-6x %-7s %s%s" % (s["offset"], s["kind"], s["text"][:110], star))
    if len(strings) > 40:
        lines.append("  … 还有 %d 条（完整列表见 --json）" % (len(strings) - 40))
    if flags:
        lines.append("[★ flag 特征] " + "; ".join(flags))
    elif clues:
        lines.append("[线索字符串] 共 %d 条（上面标 ★ 的）" % len(clues))
    if not strings:
        lines.append("  （没提取到字符串；试试调小 --min-len）")

    payload = {"ok": True, "file": a.file, "size": len(data), "entropy": round(H, 4), "verdict": verdict,
               "top_blocks": top_blocks, "strings_count": len(strings),
               "strings": strings[:200], "clues": [s["text"] for s in clues[:50]], "flags": flags}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())