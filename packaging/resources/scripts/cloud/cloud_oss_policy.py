#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_oss_policy.py — 对象存储（S3 / 阿里云 OSS 兼容）Bucket Policy & ACL 审计（CTFkit · Cloud · 第 33 轮原创 stdlib）

输入 JSON 桶策略（直接 Statement / 或 {"Bucket":..,"Policy":{...}} 包裹）或 ACL/配置文本：
  oss_public_principal（高）     Allow + Principal "*"（公共策略）
  oss_public_acl（高）           ACL 为 public-read / public-read-write / authenticated-read
  oss_public_write（高）         公共策略含写入/删除（PutObject/DeleteObject/s3:*/oss:*）
  oss_public_read（中）          公共策略含读取对象（GetObject/oss:GetObject）
  oss_public_list（中）          公共策略含列举（ListBucket/oss:ListObjects）
  oss_missing_condition（中）    公共 Allow 且无 Condition 约束
  oss_condition_wide（中）       Condition 含 0.0.0.0/0 或 * 通配
  oss_public_access_block_off（高）配置里 blockPublicAcls/publicAccessBlock 被关闭
每条 finding 给 rule / severity / statement / message / evidence / fix。

用法示例：
    python scripts/cloud/cloud_oss_policy.py --file bucket_policy.json --json
"""
import argparse
import json
import os
import re
import sys

SEV_ORDER = {"high": 0, "medium": 1, "low": 2}
RULES_CHECKED = 8


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def collect_policy(obj):
    if isinstance(obj, dict):
        if isinstance(obj.get("Statement"), (list, dict)):
            return as_list(obj["Statement"])
        for key in ("Policy", "policy", "BucketPolicy"):
            sub = obj.get(key)
            if isinstance(sub, dict) and isinstance(sub.get("Statement"), (list, dict)):
                return as_list(sub["Statement"])
            if isinstance(sub, str) and sub.strip().startswith("{"):
                try:
                    return collect_policy(json.loads(sub))
                except Exception:
                    pass
    if isinstance(obj, list):
        out = []
        for x in obj:
            out.extend(collect_policy(x))
        return out
    return []


def principal_public(st):
    p = st.get("Principal")
    if p == "*":
        return True
    if isinstance(p, dict):
        for v in p.values():
            if any(str(x).strip() == "*" for x in as_list(v)):
                return True
    return False


def condition_issues(cond):
    out = []
    if not isinstance(cond, dict):
        return out
    for op, kv in cond.items():
        if isinstance(kv, dict):
            for k, v in kv.items():
                for x in as_list(v):
                    s = str(x).strip()
                    if s in ("*", "0.0.0.0/0", "::/0") or s.endswith(":*"):
                        out.append("%s:%s=%s" % (op, k, v))
    return out


def find_acl_values(obj):
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in ("acl", "x-amz-acl", "cannedacl", "objectacl", "bucketacl"):
                out.append(str(v))
            elif isinstance(v, (dict, list)):
                out.extend(find_acl_values(v))
    elif isinstance(obj, list):
        for x in obj:
            out.extend(find_acl_values(x))
    return out


def analyze_statement(idx, st, findings, public_acl=False):
    if not isinstance(st, dict):
        return
    if str(st.get("Effect", "Allow")).lower() == "deny":
        return
    actions = [str(x) for x in as_list(st.get("Action"))]
    la = [a.lower() for a in actions]
    pub = principal_public(st)
    if not pub:
        return
    findings.append({"rule": "oss_public_principal", "severity": "high", "statement": idx,
                     "message": "Allow + Principal='*'（策略对所有人开放）", "evidence": str(st.get("Principal")),
                     "fix": "限定具体账号/ARN 或 VPC 端点，配合 Deny 关闭公共访问"})
    write = any(a in ("*", "s3:*", "oss:*") or "putobject" in a or "deleteobject" in a or "putbucket" in a or "deletebucket" in a for a in la)
    read = any("getobject" in a or a in ("s3:get*", "oss:get*") for a in la)
    lst = any("listbucket" in a or "listobjects" in a or a in ("s3:list*", "oss:list*") for a in la)
    if write:
        findings.append({"rule": "oss_public_write", "severity": "high", "statement": idx,
                         "message": "公共策略包含写入/删除权限", "evidence": ",".join(actions),
                         "fix": "移除公共写权限，写操作仅限受信角色"})
    if read:
        findings.append({"rule": "oss_public_read", "severity": "medium", "statement": idx,
                         "message": "公共策略允许读取对象", "evidence": ",".join(actions),
                         "fix": "改为私有 + 预签名 URL / CDN OAC"})
    if lst:
        findings.append({"rule": "oss_public_list", "severity": "medium", "statement": idx,
                         "message": "公共策略允许列举桶内容", "evidence": ",".join(actions),
                         "fix": "去掉公共 ListBucket/ListObjects 权限"})
    cond = st.get("Condition")
    if not cond:
        findings.append({"rule": "oss_missing_condition", "severity": "medium", "statement": idx,
                         "message": "公共 Allow 没有任何 Condition 约束", "evidence": "Condition 缺失",
                         "fix": "如确需公开，加 aws:SourceIp/s3:prefix/aws:Referer 等条件"})
    else:
        for cw in condition_issues(cond):
            findings.append({"rule": "oss_condition_wide", "severity": "medium", "statement": idx,
                             "message": "Condition 含通配/全开放值", "evidence": cw,
                             "fix": "收紧条件值，禁止 * / 0.0.0.0/0"})


def main():
    ap = argparse.ArgumentParser(description="对象存储 S3/OSS Bucket Policy & ACL 体检：公共 Principal、公共读写、列举、缺条件、ACL 公开等",
                                 epilog="示例: cloud_oss_policy.py --file bucket_policy.json --json")
    ap.add_argument("--file", default="", help="Bucket Policy JSON 或 ACL/配置文本文件")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    def fail(msg):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    if not a.file:
        return fail("需要 --file")
    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    try:
        text = open(a.file, "r", encoding="utf-8", errors="replace").read()
    except OSError as e:
        return fail("读文件失败: %s" % e)
    findings = []
    stmts = []
    obj = None
    try:
        obj = json.loads(text)
        stmts = collect_policy(obj)
    except Exception:
        obj = None
    if stmts:
        for idx, st in enumerate(stmts):
            analyze_statement(idx, st, findings)
    else:
        # ACL / 配置文本启发式
        for m in re.finditer(r"(?i)\b(public-read-write|public-read|authenticated-read)\b", text):
            line = text.count("\n", 0, m.start()) + 1
            findings.append({"rule": "oss_public_acl", "severity": "high", "statement": -1,
                             "message": "ACL 设置为 %s（公共读/写）" % m.group(1).lower(), "evidence": m.group(0),
                             "fix": "改为 private，禁用 ACL 并用桶策略做最小授权", "line": line})
    # ACL 字段检查（JSON 里的 ACL 字段或文本 ACL）
    if obj is not None:
        for v in find_acl_values(obj):
            if v.lower() in ("public-read", "public-read-write", "authenticated-read"):
                findings.append({"rule": "oss_public_acl", "severity": "high", "statement": -1,
                                 "message": "ACL 为 %s（公共读/写）" % v.lower(), "evidence": v,
                                 "fix": "改为 private，开启 Block Public Access"})
    for m in re.finditer(r"(?i)\b(blockPublicAcls|blockPublicPolicy|ignorePublicAcls|restrictPublicBuckets|publicAccessBlock)[\"']?\s*[:=]\s*[\"']?(false|off|0)\b", text):
        line = text.count("\n", 0, m.start()) + 1
        findings.append({"rule": "oss_public_access_block_off", "severity": "high", "statement": -1,
                         "message": "公共访问阻断开关 %s 被关闭" % m.group(1), "evidence": " ".join(m.group(0).split()),
                         "fix": "开启 Block Public Access（4 个开关全 true）", "line": line})
    findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x.get("statement", -1), x["rule"]))
    counts = {k: sum(1 for f in findings if f["severity"] == k) for k in ("high", "medium", "low")}
    verdict = "high" if counts["high"] else ("medium" if counts["medium"] else ("low" if counts["low"] else "clean"))
    out = {"ok": True, "file": os.path.basename(a.file), "statement_count": len(stmts),
           "rules_checked": RULES_CHECKED, "finding_count": len(findings), "counts": counts,
           "rules_hit": sorted({f["rule"] for f in findings}), "findings": findings[:200], "verdict": verdict}
    if a.json:
        print(json.dumps(out, ensure_ascii=False))
    else:
        print("[对象存储策略体检] %d 条 Statement，%d 条发现（high %d / medium %d / low %d）" % (len(stmts), len(findings), counts["high"], counts["medium"], counts["low"]))
        for f in findings[:30]:
            print("  [%s] %-26s %s" % (f["severity"], f["rule"], f["message"]))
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