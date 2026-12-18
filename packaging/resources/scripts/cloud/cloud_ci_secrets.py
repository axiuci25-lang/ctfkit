#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_ci_secrets.py — GitHub Actions / CI 工作流密钥与供应链风险扫描（CTFkit · Cloud · 第 33 轮原创 stdlib）

输入 workflow YAML（--file 单文件或 --dir 递归 *.yml/*.yaml）：
  ci_hardcoded_aws_key（高）      明文 AKIA/ASIA 访问密钥
  ci_hardcoded_token（高）        明文 ghp_/github_pat_/sk- 等 token 或 password/secret/token=明文
  ci_permissions_write_all（高）  permissions: write-all（GITHUB_TOKEN 全写）
  ci_permissions_contents_write（中） contents: write（可改代码/发版，供应链风险）
  ci_pull_request_target（高）    on: pull_request_target（不可信 PR 可触达 secrets/写权限）
  ci_script_injection（高）       run 脚本里直接展开 ${{ github.event.* }}（表达式注入）
  ci_unpinned_action（中）        uses: owner/action@main|master|v1|latest 未钉 commit SHA
  ci_secrets_inherit（中）        secrets: inherit（把全部 secrets 传给被调 workflow）
  ci_self_hosted_runner（中）     runs-on 使用 self-hosted runner

用法示例：
    python scripts/cloud/cloud_ci_secrets.py --file .github/workflows/ci.yml --json
    python scripts/cloud/cloud_ci_secrets.py --dir .github/workflows --json
"""
import argparse
import json
import os
import re
import sys

SEV_ORDER = {"high": 0, "medium": 1, "low": 2}
RULES_CHECKED = 9
RULES = [
    ("ci_hardcoded_aws_key", "high", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "明文 AWS Access Key", "改用 ${{ secrets.AWS_ACCESS_KEY_ID }} / OIDC 临时凭证"),
    ("ci_hardcoded_token", "high", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,})\b"), "明文 GitHub/API Token", "改用 ${{ secrets.* }}，并立即吊销泄露 token"),
    ("ci_hardcoded_password", "high", re.compile(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*['\"]?(?!\$\{\{)([A-Za-z0-9_\-./]{10,})['\"]?"), "疑似明文口令/密钥赋值", "改用 secrets / OIDC；不要写进 workflow"),
    ("ci_permissions_write_all", "high", re.compile(r"(?m)^\s*permissions:\s*['\"]?write-all['\"]?\s*$"), "permissions: write-all（GITHUB_TOKEN 全权限）", "改为最小权限（如 contents: read）"),
    ("ci_permissions_contents_write", "medium", re.compile(r"(?m)^\s*contents:\s*write\s*$"), "contents: write（可 push/发版）", "确认需要时仅对特定 job 授予"),
    ("ci_pull_request_target", "high", re.compile(r"(?m)^\s*pull_request_target\s*:"), "使用 pull_request_target（不可信 PR 可触达 secrets）", "改用 pull_request；必须时限制 checkout PR 代码与权限"),
    ("ci_script_injection", "high", re.compile(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|commits|review|pages)[^}]*\}\}"), "run 脚本中直接展开不可信 github.event 内容（注入）", "先把表达式放入 env，再在 run 里引用 $ENV_VAR"),
    ("ci_unpinned_action", "medium", re.compile(r"(?m)^\s*-?\s*uses:\s*[A-Za-z0-9_.\-/]+@(?:main|master|latest|v\d+(?:\.\d+)*)\s*$"), "Action 使用可变 tag（main/v1/latest）", "钉到完整 commit SHA（如 @<40位sha>）"),
    ("ci_secrets_inherit", "medium", re.compile(r"(?m)^\s*secrets:\s*inherit\s*$"), "secrets: inherit 把全部 secrets 传给被调 workflow", "显式只传需要的 secrets"),
    ("ci_self_hosted_runner", "medium", re.compile(r"(?m)^\s*runs-on:.*self-hosted"), "使用 self-hosted runner（持久化主机，易被持久化利用）", "优先 GitHub-hosted；self-hosted 要隔离并 ephermeral"),
]
# 规则列表实际 10 条（含 ci_hardcoded_password），对外 rules_checked 按列表长度
RULES_CHECKED = len(RULES)


def collect(a):
    if a.file:
        return [a.file]
    out = []
    for dp, _dns, fns in os.walk(a.dir):
        for fn in sorted(fns):
            if fn.endswith((".yml", ".yaml")):
                out.append(os.path.join(dp, fn))
    return out


def scan_text(text, filename):
    findings = []
    for rule, sev, rx, msg, fix in RULES:
        for m in rx.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            snippet = " ".join(m.group(0).split())[:140]
            findings.append({"rule": rule, "severity": sev, "file": filename, "line": line,
                             "snippet": snippet, "message": msg, "fix": fix})
    return findings


def main():
    ap = argparse.ArgumentParser(description="GitHub Actions / CI workflow 扫描：明文密钥、write-all、pull_request_target、脚本注入、未钉 SHA action 等",
                                 epilog="示例: cloud_ci_secrets.py --file ci.yml --json")
    ap.add_argument("--file", default="", help="单个 workflow YAML 文件")
    ap.add_argument("--dir", default="", help="目录（递归 *.yml / *.yaml）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    if not a.file and not a.dir:
        return fail("需要 --file 或 --dir")
    if a.file and not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    if a.dir and not os.path.isdir(a.dir):
        return fail("目录不存在: %s" % a.dir)
    files = collect(a)
    if not files:
        return fail("没找到 workflow 文件（.yml/.yaml）")
    findings = []
    for fp in files:
        try:
            text = open(fp, "rb").read().decode("utf-8", "replace")
        except OSError:
            continue
        rel = os.path.basename(fp) if a.file else os.path.relpath(fp, a.dir)
        findings.extend(scan_text(text, rel))
    findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["file"], x["line"], x["rule"]))
    counts = {k: sum(1 for f in findings if f["severity"] == k) for k in ("high", "medium", "low")}
    verdict = "high" if counts["high"] else ("medium" if counts["medium"] else ("low" if counts["low"] else "clean"))
    out = {"ok": True, "file_count": len(files), "rules_checked": RULES_CHECKED, "finding_count": len(findings),
           "counts": counts, "rules_hit": sorted({f["rule"] for f in findings}),
           "findings": findings[:300], "verdict": verdict}
    if a.json:
        print(json.dumps(out, ensure_ascii=False))
    else:
        print("[CI 工作流体检] %d 个文件，%d 条发现（high %d / medium %d / low %d）" % (len(files), len(findings), counts["high"], counts["medium"], counts["low"]))
        for f in findings[:40]:
            print("  [%s] %-26s %s:%d  %s" % (f["severity"], f["rule"], f["file"], f["line"], f["message"]))
        if not findings:
            print("  未命中任何规则（%d 条规则全过）" % RULES_CHECKED)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "异常: %s" % e}, ensure_ascii=False))
        sys.exit(2)