#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""doc_meta.py — Office 文档(.docx/.xlsx/.pptx)与 PDF 的元数据提取（CTFkit · 取证 forensics 原创 · 第 16 轮）

取证题常见问法：「文档作者是谁 / 什么时候创建的 / 最后被谁改过」。
  - OOXML（docx/xlsx/pptx 本质是 zip）：读 docProps/core.xml 与 docProps/app.xml，抽 creator/lastModifiedBy/created/modified/title/revision/Application/Company/Pages 等
  - PDF：正则读 Info 字典里的 /Author /Creator /Producer /CreationDate /ModDate /Title
输出字段字典 + flag 形态串。

用法示例：
    python scripts/forensics/doc_meta.py --file report.docx
    python scripts/forensics/doc_meta.py --file secret.pdf --json
"""
import argparse
import json
import os
import re
import sys
import zipfile

FLAG_RE = re.compile(r"(?:flag|ctf|nctf|nssctf|iscc)\{[^}\r\n]{1,200}\}", re.I)
TAG_RE = re.compile(r"<([\w:]+)>([^<]*)</\1>")
PDF_KEYS = ["Author", "Creator", "Producer", "Title", "Subject", "Keywords", "CreationDate", "ModDate"]


def parse_ooxml(path):
    fields = {}
    try:
        zf = zipfile.ZipFile(path)
    except Exception as e:
        return None, "不是 zip/OOXML: %s" % e
    names = zf.namelist()
    if "docProps/core.xml" not in names and "word/document.xml" not in names and not any(
            n.startswith(("xl/", "ppt/")) for n in names) and not any(n.startswith("docProps/") for n in names):
        return None, "zip 里没有 docProps/ 也不是 docx/xlsx/pptx 结构"
    for part in ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"):
        if part in names:
            try:
                xml = zf.read(part).decode("utf-8", "replace")
            except Exception:
                continue
            for tag, val in TAG_RE.findall(xml):
                val = val.strip()
                if val:
                    fields[tag.split(":")[-1]] = val
    try:
        zf.close()
    except Exception:
        pass
    return fields, None


def parse_pdf(path):
    with open(path, "rb") as f:
        data = f.read()
    if not data.startswith(b"%PDF-"):
        return None
    text = data.decode("latin-1", "replace")
    fields = {}
    for k in PDF_KEYS:
        m = re.search(r"/%s\s*\(([^()]*)\)" % k, text)
        if m:
            fields[k] = m.group(1).strip()
    # XMP 元数据兜底（<dc:creator> 等）
    for tag, val in TAG_RE.findall(text[:200000]):
        if tag.startswith(("dc:", "xmp:", "pdf:")):
            fields.setdefault(tag.split(":")[-1], val.strip())
    return fields


def main():
    ap = argparse.ArgumentParser(description="提取 Office(docx/xlsx/pptx) 与 PDF 元数据（作者/创建修改时间/工具/公司）+ flag 串",
                                 epilog="示例: doc_meta.py --file report.docx --json")
    ap.add_argument("--file", required=True, help=".docx/.xlsx/.pptx/.pdf 文档")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        with open(a.file, "rb") as f:
            head = f.read(8)
    except OSError as e:
        return fail("读取失败: %s" % e)
    kind, fields, err = None, None, None
    if head.startswith(b"PK"):
        kind = "ooxml"
        fields, err = parse_ooxml(a.file)
    elif head.startswith(b"%PDF-"):
        kind = "pdf"
        fields = parse_pdf(a.file)
        if fields is None:
            err = "不是 PDF"
    else:
        return fail("不认识的文档类型（既不是 zip 类 OOXML 也不是 %%PDF-）")
    if fields is None:
        return fail(err or "解析失败")
    flags = sorted({m.group(0) for m in FLAG_RE.finditer("\n".join(str(v) for v in fields.values()))})
    log = ["[文档元数据] %s | 类型=%s | 字段 %d 个 | flag 命中 %d" % (os.path.basename(a.file), kind, len(fields), len(flags))]
    for k, v in fields.items():
        log.append("  %-18s %s" % (k + ":", v[:140]))
    if not fields:
        log.append("  （没有任何元数据字段——可能被工具剥离过，CTF 里常见「去元数据」或元数据被清 0）")
    for fl in flags:
        log.append("  [flag] %s" % fl)
    payload = {"ok": True, "kind": kind, "fields": fields, "flags": flags}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())