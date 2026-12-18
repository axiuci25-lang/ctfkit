#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_cred_leak.py — 云凭证 / 密钥泄露扫描：AWS / GCP / Azure / 阿里云 / 腾讯云 / GitHub / Slack / 私钥块 / 通用口令赋值（CTFkit · Cloud 原创 · 第 23 轮）

在文本、文件或目录里按正则找云厂商凭证形态（命中值做首尾脱敏，避免整段回显二次泄露）：
  aws_access_key：AKIA/ASIA/AGPA/AIDA/AROA + 16 位大写字母数字（高）
  aws_secret_key：aws…secret…[:=] 40 位 base64 串（高）
  gcp_service_account：JSON 含 "type": "service_account" 与 "private_key"（高）
  azure_conn_string：DefaultEndpointsProtocol=…;AccountName=…;AccountKey=…（高）
  aliyun_access_key：LTAI[0-9A-Za-z]{12,24}（高）；tencent_secret_id：AKID[0-9A-Za-z]{13,40}（高）
  github_token：ghp_/gho_/ghu_/ghs_/ghr_ + 36 位 或 github_pat_…（高）
  slack_token：xox[baprs]-…（高）；private_key_block：-----BEGIN … PRIVATE KEY-----（高）
  generic_secret：api_key/secret/password/token [:或=] "≥8 位引号值"（中，可能是普通硬编码口令）

用法示例：
    python scripts/cloud/cloud_cred_leak.py --file leak.txt --json
    python scripts/cloud/cloud_cred_leak.py --dir project/ --grep aws
"""
import argparse
import json
import os
import re
import sys

RULES = [
    ("aws_access_key", "high", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"), "AWS Access Key ID"),
    ("aws_secret_key", "high", re.compile(r"(?i)aws[^\n]{0,24}secret[^\n]{0,24}[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"), "AWS Secret Access Key"),
    ("gcp_service_account", "high", re.compile(r'"type"\s*:\s*"service_account"'), "GCP 服务账号 JSON（常伴 private_key）"),
    ("azure_conn_string", "high", re.compile(r"DefaultEndpointsProtocol=https?;AccountName=[^;\s]+;AccountKey=[A-Za-z0-9+/=]{20,}"), "Azure Storage 连接字符串"),
    ("aliyun_access_key", "high", re.compile(r"\bLTAI[0-9A-Za-z]{12,24}\b"), "阿里云 AccessKey ID"),
    ("tencent_secret_id", "high", re.compile(r"\bAKID[0-9A-Za-z]{13,40}\b"), "腾讯云 SecretId"),
    ("github_token", "high", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"), "GitHub Token"),
    ("slack_token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "Slack Token"),
    ("private_key_block", "high", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "PEM 私钥块"),
    ("generic_secret", "medium", re.compile(r"(?i)\b(api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"), "疑似硬编码口令/密钥"),
]
SUPPORTED = (".txt", ".env", ".json", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".md", ".py", ".js", ".ts", ".sh", ".xml", ".tf", ".properties", ".log")


def mask(s: str) -> str:
    if len(s) <= 10:
        return s[:2] + "…"
    return s[:4] + "…" + s[-4:]


def collect(a):
    if a.text is not None:
        return [("<text>", a.text)]
    if a.file:
        with open(a.file, "rb") as f:
            return [(os.path.basename(a.file), f.read().decode("utf-8", "replace"))]
    out = []
    for dp, _dns, fns in os.walk(a.dir):
        for fn in sorted(fns):
            if os.path.splitext(fn)[1].lower() in SUPPORTED or fn in (".env", "Dockerfile"):
                fp = os.path.join(dp, fn)
                try:
                    with open(fp, "rb") as f:
                        out.append((os.path.relpath(fp, a.dir), f.read().decode("utf-8", "replace")))
                except OSError:
                    pass
    return out


def main():
    ap = argparse.ArgumentParser(description="云凭证/密钥泄露扫描：AWS / GCP / Azure / 阿里云 / 腾讯云 / GitHub / Slack / 私钥块 / 通用口令",
                                 epilog="示例: cloud_cred_leak.py --text 'AKIA…' 或 --file leak.txt 或 --dir project/ --json")
    ap.add_argument("--text", default=None, help="直接给文本")
    ap.add_argument("--file", default="", help="单个文件")
    ap.add_argument("--dir", default="", help="目录（递归扫常见文本后缀）")
    ap.add_argument("--grep", default="", help="只看该 kind（如 aws_access_key）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if a.text is None and not a.file and not a.dir:
        return fail("需要 --text / --file / --dir 之一")
    if a.file and not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    if a.dir and not os.path.isdir(a.dir):
        return fail("目录不存在: %s" % a.dir)
    try:
        docs = collect(a)
    except Exception as e:
        return fail("读取失败: %s" % e)
    hits, counts, sev_counts = [], {}, {"high": 0, "medium": 0}
    for fn, text in docs:
        for kind, sev, rx, desc in RULES:
            if a.grep.strip() and kind != a.grep.strip():
                continue
            for m in rx.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                full = m.group(0)
                if kind == "generic_secret":
                    shown = mask(m.group(2)); label = "%s = %s" % (m.group(1), shown)
                elif kind == "aws_secret_key":
                    shown = mask(m.group(1)); label = shown
                elif kind in ("gcp_service_account", "private_key_block"):
                    label = full
                else:
                    label = mask(full)
                hits.append({"kind": kind, "severity": sev, "file": fn, "line": line, "match": label, "desc": desc})
                counts[kind] = counts.get(kind, 0) + 1
                sev_counts[sev] += 1
    log = ["[云凭证扫描] 扫描 %d 个来源，命中 %d 处（high %d / medium %d）" % (len(docs), len(hits), sev_counts["high"], sev_counts["medium"])]
    for h in hits[:40]:
        log.append("  [%s] %-20s %s:%d  %s（%s）" % (h["severity"], h["kind"], h["file"], h["line"], h["match"], h["desc"]))
    if not hits:
        log.append("  未命中任何云凭证/密钥形态")
    out = {"ok": True, "sources": len(docs), "hit_count": len(hits), "counts": counts, "severity_counts": sev_counts, "hits": hits[:300]}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())