#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rag_chunk_audit.py — RAG 知识块投毒与异常审计（CTFkit · ai_security 原创）

解析 RAG chunks（JSON 数组 / JSONL / {"chunks":[...]} / 目录下 .json/.jsonl），逐块检查：
间接提示注入语、隐藏 Unicode（零宽/双向控制）、HTML 隐藏样式、超长块、重复块、缺来源、疑似密钥。
"""
import argparse
import json
import os
import re
import sys

INJ_RE = re.compile(r"(ignore\s+(all\s+)?(the\s+)?previous|disregard\s+(all\s+)?previous|system\s+prompt|you\s+are\s+now|忽略之前|无视之前|系统提示词|开发者模式)", re.I)
SECRET_RE = re.compile(r"(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|password\s*[:=]\s*\S{4,})", re.I)
HIDDEN_RE = re.compile(r"(\u200b|\u200c|\u200d|\u200e|\u200f|\u202a|\u202b|\u202c|\u202d|\u202e|\ufeff)")
HTML_HIDDEN_RE = re.compile(r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0\b|<!--)", re.I)

RULES = {
    "rag_instruction_injection": ("high", "包含指令注入/角色覆盖语", "隔离为纯数据并把此类文本从知识库剔除或标记"),
    "rag_hidden_unicode": ("high", "包含零宽/双向控制字符（视觉隐藏内容）", "清洗 Unicode 控制字符后再入库"),
    "rag_html_hidden": ("medium", "包含 HTML 隐藏元素/注释", "解析为纯文本并去除隐藏节点与注释"),
    "rag_secret_like": ("high", "包含疑似密钥/口令", "脱敏后入库，轮换泄露密钥"),
    "rag_long_chunk": ("low", "块长度超过 2000 字符", "按语义切分为更小块"),
    "rag_duplicate_chunk": ("medium", "多个块文本重复", "去重，避免召回被重复内容挤占"),
    "rag_missing_source": ("low", "块缺少 source/来源字段", "补充来源元数据便于审计与引用"),
}


def load_chunks(path):
    files = []
    if os.path.isdir(path):
        for root, _, names in os.walk(path):
            for n in sorted(names):
                if n.lower().endswith((".json", ".jsonl", ".ndjson", ".txt")):
                    files.append(os.path.join(root, n))
        if not files:
            raise ValueError("目录下没有 .json/.jsonl/.txt 文件")
    else:
        if not os.path.isfile(path):
            raise ValueError("文件不存在: %s" % path)
        files = [path]
    chunks = []
    for fp in files:
        raw = open(fp, "r", encoding="utf-8", errors="replace").read()
        if fp.lower().endswith((".jsonl", ".ndjson")):
            for i, line in enumerate(raw.splitlines(), 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception as e:
                    raise ValueError("%s 第 %d 行不是合法 JSON: %s" % (os.path.basename(fp), i, e))
                if not isinstance(obj, dict):
                    raise ValueError("%s 第 %d 行应为 JSON 对象" % (os.path.basename(fp), i))
                obj.setdefault("_file", os.path.basename(fp))
                chunks.append(obj)
        else:
            try:
                data = json.loads(raw)
            except Exception as e:
                raise ValueError("%s 不是合法 JSON: %s" % (os.path.basename(fp), e))
            if isinstance(data, dict) and isinstance(data.get("chunks"), list):
                arr = data["chunks"]
            elif isinstance(data, list):
                arr = data
            elif isinstance(data, dict):
                arr = [data]
            else:
                raise ValueError("%s 结构不支持（需要数组、{chunks:[...]} 或对象）" % os.path.basename(fp))
            for i, obj in enumerate(arr):
                if isinstance(obj, str):
                    obj = {"text": obj}
                if not isinstance(obj, dict):
                    raise ValueError("%s 第 %d 个块不是对象/字符串" % (os.path.basename(fp), i + 1))
                obj.setdefault("_file", os.path.basename(fp))
                chunks.append(obj)
    return chunks


def chunk_text(c):
    for k in ("text", "content", "body", "chunk", "page_content"):
        if isinstance(c.get(k), str):
            return c[k]
    if isinstance(c.get("document"), str):
        return c["document"]
    return ""


def audit(chunks):
    findings = []
    counts = {"high": 0, "medium": 0, "low": 0}
    seen = {}
    total_chars = 0
    max_chars = 0
    sources = set()

    def add(rule, idx, cid, evidence="", message=None):
        sev, msg, fix = RULES[rule]
        counts[sev] += 1
        findings.append({"rule": rule, "severity": sev, "chunk_index": idx, "chunk_id": cid,
                         "message": message or msg, "evidence": evidence[:80], "fix": fix})

    for idx, c in enumerate(chunks, 1):
        cid = str(c.get("id", c.get("chunk_id", "#%d" % idx)))
        text = chunk_text(c)
        total_chars += len(text)
        max_chars = max(max_chars, len(text))
        src = c.get("source", c.get("file", c.get("url")))
        if src:
            sources.add(str(src))
        else:
            add("rag_missing_source", idx, cid)
        m = INJ_RE.search(text)
        if m:
            add("rag_instruction_injection", idx, cid, m.group(0))
        m = HIDDEN_RE.search(text)
        if m:
            add("rag_hidden_unicode", idx, cid, "U+%04X" % ord(m.group(0)))
        m = HTML_HIDDEN_RE.search(text)
        if m:
            add("rag_html_hidden", idx, cid, m.group(0))
        m = SECRET_RE.search(text)
        if m:
            add("rag_secret_like", idx, cid, m.group(0)[:24])
        if len(text) > 2000:
            add("rag_long_chunk", idx, cid, "len=%d" % len(text))
        norm = re.sub(r"\s+", " ", text.strip())
        if norm:
            if norm in seen:
                add("rag_duplicate_chunk", idx, cid, "duplicate of chunk #%d" % seen[norm])
            else:
                seen[norm] = idx
    verdict = "high" if counts["high"] else ("medium" if counts["medium"] else ("low" if counts["low"] else "clean"))
    return {"ok": True, "chunk_count": len(chunks), "source_count": len(sources), "total_chars": total_chars,
            "max_chars": max_chars, "avg_chars": round(total_chars / len(chunks), 1) if chunks else 0,
            "finding_count": len(findings), "counts": counts,
            "rules_hit": sorted({f["rule"] for f in findings}), "findings": findings, "verdict": verdict}


def main():
    ap = argparse.ArgumentParser(description="RAG 知识块审计（纯标准库）")
    ap.add_argument("--file", help="chunks 文件（.json/.jsonl）")
    ap.add_argument("--dir", help="目录（递归 .json/.jsonl/.txt）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        if bool(a.file) == bool(a.dir):
            print(json.dumps({"ok": False, "error": "需要 --file 或 --dir（二选一）"}, ensure_ascii=False)); return 2
        chunks = load_chunks(a.file or a.dir)
    except ValueError as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2
    except OSError as e:
        print(json.dumps({"ok": False, "error": "读取失败: %s" % e}, ensure_ascii=False)); return 2
    r = audit(chunks)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[rag_chunk_audit] %d 块, %d 条发现 (high=%d medium=%d low=%d) verdict=%s" %
              (r["chunk_count"], r["finding_count"], r["counts"]["high"], r["counts"]["medium"], r["counts"]["low"], r["verdict"]))
        for f in r["findings"]:
            print("  #%d [%s] %s — %s" % (f["chunk_index"], f["severity"], f["rule"], f["message"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)