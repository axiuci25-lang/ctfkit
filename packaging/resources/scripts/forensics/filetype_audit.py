#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""filetype_audit.py — 真实文件类型 vs 扩展名核对（揪出改后缀伪装的题面文件）（CTFkit · 取证 forensics 原创 · 第 15 轮）

取证题常见套路：把 zip/rar 改成 .jpg、把 PNG 改成 .txt、把文本改成 .png。
本工具扫 --dir：按魔数判「真实类型」，和扩展名期望比对，报告 mismatch、双扩展名（如 a.jpg.exe）、空文件，并给类型统计。

用法示例：
    python scripts/forensics/filetype_audit.py --dir evidence/
    python scripts/forensics/filetype_audit.py --dir uploads/ --json
"""
import argparse
import json
import os
import sys

EXT_EXPECT = {
    ".png": "png", ".jpg": "jpg", ".jpeg": "jpg", ".gif": "gif", ".pdf": "pdf", ".zip": "zip", ".gz": "gzip",
    ".7z": "7z", ".xz": "xz", ".bz2": "bz2", ".rar": "rar", ".elf": "elf", ".exe": "pe", ".dll": "pe", ".sys": "pe",
    ".db": "sqlite", ".sqlite": "sqlite", ".java": "java-class", ".class": "java-class",
    ".txt": "text", ".md": "text", ".py": "text", ".c": "text", ".h": "text", ".json": "text", ".xml": "text",
    ".html": "text", ".htm": "text", ".log": "text", ".csv": "text", ".js": "text", ".php": "text", ".sh": "text",
    ".ini": "text", ".cfg": "text", ".yaml": "text", ".yml": "text",
}
DOUBLE_EXT = (".exe", ".dll", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".vbs", ".jar", ".lnk")


def sniff(data: bytes) -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return "zip"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if data.startswith(b"BZh"):
        return "bz2"
    if data.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return "java-class"
    if data.startswith(b"BM"):
        return "bmp"
    if data.startswith(b"RIFF") and data[8:12] == b"WAVE":
        return "wav"
    if len(data) >= 8 and data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    sample = data[:4096]
    if sample and b"\x00" not in sample:
        printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
        if printable / len(sample) >= 0.9:
            return "text"
    return "data"


def main():
    ap = argparse.ArgumentParser(description="核对文件真实魔数类型与扩展名是否一致（伪装文件/双扩展名/空文件）",
                                 epilog="示例: filetype_audit.py --dir evidence --json")
    ap.add_argument("--dir", required=True, help="要扫的目录")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isdir(a.dir):
        return fail("目录不存在: %s" % a.dir, 2)
    total, mismatches, double_ext, empties, summary = 0, [], [], [], {}
    for dp, dns, fns in os.walk(a.dir):
        dns.sort()
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, a.dir).replace(os.sep, "/")
            try:
                sz = os.path.getsize(p)
                with open(p, "rb") as f:
                    head = f.read(4096)
            except OSError:
                continue
            total += 1
            base, ext = os.path.splitext(fn)
            ext = ext.lower()
            real = sniff(head) if sz > 0 else "empty"
            summary[real] = summary.get(real, 0) + 1
            if sz == 0:
                empties.append(rel)
                continue
            low = fn.lower()
            if any(low.endswith(d) and low.count(".") >= 2 for d in DOUBLE_EXT):
                double_ext.append(rel)
            exp = EXT_EXPECT.get(ext)
            if ext == "" or exp is None:
                continue
            if exp == "text":
                if real != "text":
                    mismatches.append({"path": rel, "ext": ext, "expect": exp, "real": real})
            elif real != exp:
                mismatches.append({"path": rel, "ext": ext, "expect": exp, "real": real})
    log = ["[文件类型核对] %s | 文件 %d 个 | 伪装/不一致 %d 个 | 双扩展名 %d 个 | 空文件 %d 个" % (
        a.dir, total, len(mismatches), len(double_ext), len(empties)),
        "  真实类型分布: " + ", ".join("%s×%d" % kv for kv in sorted(summary.items(), key=lambda kv: -kv[1])[:10])]
    for m in mismatches[:30]:
        log.append("  [伪装?] %-40s 扩展名 %s 期望 %s → 实际 %s" % (m["path"], m["ext"], m["expect"], m["real"]))
    for d in double_ext[:15]:
        log.append("  [双扩展名] %s" % d)
    for e in empties[:15]:
        log.append("  [空文件] %s" % e)
    if not mismatches and not double_ext and not empties:
        log.append("  [OK] 没发现扩展名与真实类型不一致的文件")
    payload = {"ok": True, "dir": a.dir, "count": total, "mismatch_count": len(mismatches), "mismatches": mismatches[:80],
               "double_ext": double_ext[:40], "empty_files": empties[:40], "type_summary": summary}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())