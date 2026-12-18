#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pdf_probe.py — PDF 结构速览 / 流解压找 flag / 危险动作检查（CTFkit · Misc 扩展原创）

不依赖第三方库：
  - 头版本、对象数、xref/trailer、是否加密 /Encrypt
  - 元数据 /Title /Author /Creator /Producer
  - 每个 stream 尝试 zlib 解压（/FlateDecode），在原文与解压结果里搜 flag{...} 与关键词（flag / ctf / secret）
  - 危险项：/JavaScript /JS /Launch /OpenAction /URI /EmbeddedFile /AcroForm

用法示例：
    python scripts/misc/pdf_probe.py --file secret.pdf
    python scripts/misc/pdf_probe.py --file secret.pdf --json
"""
import argparse
import json
import re
import sys
import zlib

FLAG_RE = re.compile(rb"[A-Za-z0-9_]{2,16}\{[^}\r\n]{1,200}\}")
KEYWORDS = (b"flag", b"ctf", b"secret", b"key", b"passw")


def meta_field(data: bytes, key: bytes):
    m = re.search(rb"/" + key + rb"\s*\(((?:\\.|[^\\)])*)\)", data)
    if m:
        return m.group(1).decode("latin-1", "replace")[:160]
    m = re.search(rb"/" + key + rb"\s*<([0-9A-Fa-f\s]+)>", data)
    if m:
        try:
            return bytes.fromhex(m.group(1).decode()).decode("utf-16-be", "replace")[:160]
        except Exception:
            return "(hex)"
    return None


def main():
    ap = argparse.ArgumentParser(description="PDF 速览：对象/元数据/流解压找 flag/危险动作（JavaScript、Launch、URI…）",
                                 epilog="示例: pdf_probe.py --file secret.pdf")
    ap.add_argument("--file", required=True, help="PDF 文件路径")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        data = open(a.file, "rb").read()
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False) if a.json else "[!] 读文件失败: %s" % e)
        return 2
    m = re.search(rb"%PDF-(\d\.\d)", data[:1024])
    if not m:
        msg = "不是 PDF（没找到 %PDF- 头）"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    version = m.group(1).decode()
    n_obj = len(re.findall(rb"\d+\s+\d+\s+obj\b", data))
    encrypted = b"/Encrypt" in data
    xref = len(re.findall(rb"\bxref\b", data))
    meta = {k.decode(): meta_field(data, k) for k in (b"Title", b"Author", b"Creator", b"Producer", b"Subject")}
    meta = {k: v for k, v in meta.items() if v}

    # 危险 / 关注项
    hits = {}
    for name, pat in (("/JavaScript", rb"/JavaScript"), ("/JS", rb"/\s*JS\b"), ("/Launch", rb"/Launch"), ("/OpenAction", rb"/OpenAction"),
                      ("/URI", rb"/URI"), ("/EmbeddedFile", rb"/EmbeddedFile"), ("/AcroForm", rb"/AcroForm"), ("/XFA", rb"/XFA")):
        c = len(re.findall(pat, data))
        if c:
            hits[name] = c

    # 流：原文 + 尝试 zlib 解压
    streams = []
    flags = []
    kw_hits = []
    for i, sm in enumerate(re.finditer(rb"stream\r?\n", data)):
        start = sm.end()
        end = data.find(b"endstream", start)
        if end < 0:
            break
        raw = data[start:end].rstrip(b"\r\n")
        plain = raw
        if b"FlateDecode" in data[max(0, sm.start() - 300):sm.start()]:
            for wbits in (15, -15, 47):
                try:
                    plain = zlib.decompress(raw, wbits)
                    break
                except Exception:
                    continue
        streams.append({"index": i, "raw": len(raw), "decoded": len(plain), "decoded_ok": plain is not raw})
        for blob in (raw, plain):
            for fm in FLAG_RE.finditer(blob):
                s = fm.group(0).decode("latin-1", "replace")
                if s not in flags:
                    flags.append(s)
            low = blob.lower()
            for kw in KEYWORDS:
                p = low.find(kw)
                if p >= 0:
                    ctx = blob[max(0, p - 20):p + 60].decode("latin-1", "replace").replace("\n", " ")
                    kw_hits.append({"keyword": kw.decode(), "stream": i, "context": ctx[:100]})
                    break

    lines = ["[文件] %s（%d 字节）" % (a.file, len(data)),
             "[PDF 版本] %s；对象 %d 个；xref 表 %d 处；加密: %s" % (version, n_obj, xref, "是 /Encrypt" if encrypted else "否")]
    if meta:
        lines.append("[元数据] " + "；".join("%s=%r" % (k, v) for k, v in meta.items()))
    if hits:
        lines.append("[关注项] " + "  ".join("%s×%d" % (k, v) for k, v in hits.items()))
    lines.append("[流] 共 %d 个 stream（成功解压 %d 个）" % (len(streams), sum(1 for s in streams if s["decoded_ok"])))
    if flags:
        lines.append("[发现 flag 样式] " + ", ".join(flags[:10]))
    for kh in kw_hits[:8]:
        lines.append("  [关键词 %s @stream %d] %s" % (kh["keyword"], kh["stream"], kh["context"]))
    if not flags and not kw_hits:
        lines.append("[提示] 原文与解压后的流里没搜到 flag/关键词；可试试 jpg_exif 看尾附数据，或手看 stream 十六进制。")
    payload = {"ok": True, "file": a.file, "version": version, "objects": n_obj, "encrypted": encrypted,
               "meta": meta, "interesting": hits, "streams": streams, "flags": flags, "keyword_hits": kw_hits[:20]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())