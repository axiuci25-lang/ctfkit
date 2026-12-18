#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_terraform_audit.py — Terraform / IaC 配置静态检查：公开桶·0.0.0.0/0 入站·明文密钥·未加密·关闭版本管理（CTFkit · Cloud 原创 · 第 23 轮）

输入 .tf 文件或目录（递归 *.tf），按行/多行正则逐条规则体检：
  s3_public_acl（高危）：acl = "public-read" / "public-read-write" / "authenticated-read"
  iam_wildcard（高危）：Principal/Resource/Action/actions 含 "*"；iam_public_policy（高危）：Principal = "*"
  open_ingress_v4 / open_ingress_v6（高危）：cidr_blocks 含 0.0.0.0/0 或 ::/0；sg_all_protocols（高危）：protocol = "-1"
  publicly_accessible（高危）：RDS publicly_accessible = true；ec2_public_ip（中危）：associate_public_ip_address = true
  hardcoded_secret（高危）：access_key/secret_key/password/token = "非变量明文"
  encryption_disabled（高危）：encrypted = false / storage_encrypted = false
  versioning_disabled（中危）：versioning 块里 enabled = false 或 status = "Disabled"（或 versioning = false）
  force_destroy（中危）：force_destroy = true；skip_final_snapshot（中危）：skip_final_snapshot = true
  api_auth_none（高危）：authorization = "NONE"（API Gateway 无鉴权）
每条 finding 给 规则、级别、文件:行号、原文片段、说明与修复建议。

用法示例：
    python scripts/cloud/cloud_terraform_audit.py --file main.tf --json
"""
import argparse
import json
import os
import re
import sys

RULES = [
    ("s3_public_acl", "high", re.compile(r'\bacl\s*=\s*"(public-read|public-read-write|authenticated-read)"'), "S3/资源 ACL 对公共读/写开放", "改为 private，用桶策略/Bucket Owner Enforced 显式授权"),
    ("iam_public_policy", "high", re.compile(r'Principal["\']?\s*[:=]\s*"\*"|principals\s*\{[^}]*identifiers\s*=\s*\[\s*"\*"'), "策略主体为 *（任何人）", "限定具体账号/ARN，避免 Principal=*"),
    ("iam_wildcard", "high", re.compile(r'"(Action|Resource)"\s*:\s*"\*"|\b(actions?|resources?)\s*=\s*\[\s*"\*"'), "策略 Action/Resource 为 *（全通配）", "按最小权限收窄 action 与 resource"),
    ("open_ingress_v4", "high", re.compile(r'cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"', re.S), "安全组/网络入站对 0.0.0.0/0 开放", "把 0.0.0.0/0 收紧到办公/VPN 网段，敏感端口禁止公网"),
    ("open_ingress_v6", "high", re.compile(r'cidr_blocks\s*=\s*\[[^\]]*"::/0"', re.S), "安全组入站对 ::/0 开放", "同上，收窄 IPv6 源"),
    ("sg_all_protocols", "high", re.compile(r'\bprotocol\s*=\s*"-1"'), "安全组放通全部协议/端口", "只开放必要端口与协议"),
    ("publicly_accessible", "high", re.compile(r'publicly_accessible\s*=\s*true'), "RDS/数据库公开可访问", "放私有子网并关闭 publicly_accessible"),
    ("hardcoded_secret", "high", re.compile(r'(?i)\b(access[_-]?key|secret[_-]?key|password|passwd|token|api[_-]?key)\s*=\s*"(?!var\.|env\.|\$\{)([^"\n]{6,})"'), "明文硬编码密钥/口令", "改用 var.* / Secrets Manager / SSM Parameter Store / vault"),
    ("encryption_disabled", "high", re.compile(r'\b(storage_encrypted|encrypted|kms_key_enabled)\s*=\s*false'), "存储/磁盘未加密", "开启 KMS 加密"),
    ("versioning_disabled", "medium", re.compile(r'versioning\s*\{[^}]*enabled\s*=\s*false|\bstatus\s*=\s*"Disabled"|\bversioning\s*=\s*false', re.S), "关闭对象版本管理（删改不可恢复）", "开启 versioning 并配生命周期"),
    ("force_destroy", "medium", re.compile(r'\bforce_destroy\s*=\s*true'), "桶/资源允许强制销毁（停机即删数据）", "设 force_destroy = false"),
    ("skip_final_snapshot", "medium", re.compile(r'\bskip_final_snapshot\s*=\s*true'), "删除数据库时跳过最终快照", "设 skip_final_snapshot = false"),
    ("ec2_public_ip", "medium", re.compile(r'\bassociate_public_ip_address\s*=\s*true'), "EC2 默认分配公网 IP", "非必要不分配公网 IP，走 NAT/Bastion"),
    ("api_auth_none", "high", re.compile(r'\bauthorization\s*=\s*"NONE"'), "API Gateway 方法无鉴权", "改用 IAM/Cognito/Lambda Authorizer"),
]
SEV_ORDER = {"high": 0, "medium": 1}


def collect(a):
    if a.file:
        return [a.file]
    out = []
    for dp, _dns, fns in os.walk(a.dir):
        for fn in sorted(fns):
            if fn.endswith(".tf"):
                out.append(os.path.join(dp, fn))
    return out


def main():
    ap = argparse.ArgumentParser(description="Terraform / IaC 静态检查：公开桶·0.0.0.0/0 入站·明文密钥·未加密·版本管理·API 无鉴权等 14 条规则",
                                 epilog="示例: cloud_terraform_audit.py --file main.tf --json")
    ap.add_argument("--file", default="", help="单个 .tf 文件")
    ap.add_argument("--dir", default="", help="目录（递归 *.tf）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not a.file and not a.dir:
        return fail("需要 --file 或 --dir")
    if a.file and not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    if a.dir and not os.path.isdir(a.dir):
        return fail("目录不存在: %s" % a.dir)
    files = collect(a)
    if not files:
        return fail("没找到 .tf 文件")
    findings = []
    for fp in files:
        try:
            with open(fp, "rb") as f:
                text = f.read().decode("utf-8", "replace")
        except OSError:
            continue
        for rule, sev, rx, msg, fix in RULES:
            for m in rx.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                snippet = " ".join(m.group(0).split())[:120]
                findings.append({"rule": rule, "severity": sev, "file": os.path.basename(fp), "line": line,
                                 "snippet": snippet, "message": msg, "fix": fix})
    findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["file"], x["line"]))
    counts = {"high": sum(1 for f in findings if f["severity"] == "high"), "medium": sum(1 for f in findings if f["severity"] == "medium")}
    rules_hit = sorted({f["rule"] for f in findings})
    log = ["[Terraform 体检] %d 个 .tf 文件，%d 条发现（high %d / medium %d）" % (len(files), len(findings), counts["high"], counts["medium"])]
    for f_ in findings[:40]:
        log.append("  [%s] %-20s %s:%d  %s" % (f_["severity"], f_["rule"], f_["file"], f_["line"], f_["message"]))
    if not findings:
        log.append("  未命中任何规则（14 条规则全过）")
    out = {"ok": True, "file_count": len(files), "rules_checked": len(RULES), "finding_count": len(findings),
           "counts": counts, "rules_hit": rules_hit, "findings": findings[:300], "verdict": "high" if counts["high"] else ("medium" if counts["medium"] else "clean")}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())