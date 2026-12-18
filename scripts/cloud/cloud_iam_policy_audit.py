#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_iam_policy_audit.py — AWS IAM 策略 JSON 体检：Action/Resource 通配、NotAction、PassRole 组合提权、无条件 AssumeRole、权限提升动作（CTFkit · Cloud 原创 · 第 23 轮）

输入 IAM policy JSON（{"Statement":[…]} / 单个 statement / statement 数组；Statement 可以是对象或数组）：
  规则（只看 Allow 语句，另注 Deny）：
  action_wildcard（critical/high）：Action "*" → critical；"服务:*"（如 s3:*）→ high
  resource_wildcard（high）：Resource "*"
  not_action（medium）：NotAction（黑名单式授权，容易意外放行）
  passrole_chain（high）：同时有 iam:PassRole 与 ec2:RunInstances / lambda:CreateFunction / ecs:RegisterTaskDefinition / glue:CreateDevEndpoint（经典提权组合）
  privilege_actions（high）：iam:CreatePolicyVersion / iam:SetDefaultPolicyVersion / iam:AttachUserPolicy / iam:AttachRolePolicy / iam:PutUserPolicy / iam:PutRolePolicy / sts:AssumeRole / iam:CreateAccessKey / iam:UpdateAssumeRolePolicy
  assume_role_unconditional（medium）：sts:AssumeRole 且没有 Condition
  --action s3:GetObject [--resource arn:…]：模拟评估——显式 Deny 优先，其次匹配任一 Allow（fnmatch 通配），返回 allowed 与命中的 statement 序号。

用法示例：
    python scripts/cloud/cloud_iam_policy_audit.py --file policy.json --action s3:GetObject --resource arn:aws:s3:::ctf-bucket/a --json
"""
import argparse
import fnmatch
import json
import os
import sys

HIGH_ACTIONS = [
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy", "iam:AttachRolePolicy",
    "iam:PutUserPolicy", "iam:PutRolePolicy", "iam:CreateAccessKey", "iam:UpdateAssumeRolePolicy", "sts:AssumeRole",
]
PASSROLE_PARTNERS = ["ec2:RunInstances", "lambda:CreateFunction", "ecs:RegisterTaskDefinition", "glue:CreateDevEndpoint", "ec2:RunInstances*"]


def as_list(v):
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v]
    return [str(v)]


def match_action(pat: str, action: str) -> bool:
    return fnmatch.fnmatchcase(action.lower(), pat.lower())


def main():
    ap = argparse.ArgumentParser(description="AWS IAM 策略 JSON 体检：通配/NotAction/PassRole 提权组合/无条件 AssumeRole/权限提升动作 + --action 模拟评估",
                                 epilog="示例: cloud_iam_policy_audit.py --file policy.json --action s3:GetObject --json")
    ap.add_argument("--file", required=True, help="IAM policy JSON 文件")
    ap.add_argument("--action", default="", help="模拟：要评估的 action（如 s3:GetObject）")
    ap.add_argument("--resource", default="*", help="模拟：资源 ARN（默认 *）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    try:
        with open(a.file, "rb") as f:
            doc = json.loads(f.read().decode("utf-8-sig"))
    except Exception as e:
        return fail("JSON 解析失败: %s" % e)
    if isinstance(doc, list):
        stmts = doc
    elif isinstance(doc, dict) and "Statement" in doc:
        stmts = doc["Statement"]
    elif isinstance(doc, dict) and ("Effect" in doc or "Action" in doc or "NotAction" in doc):
        stmts = [doc]
    else:
        return fail("不是 IAM policy（需要 Statement 或单个 statement）")
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list) or not stmts:
        return fail("Statement 为空或格式不对")
    findings = []
    all_actions = []
    for i, st in enumerate(stmts):
        if not isinstance(st, dict):
            continue
        effect = str(st.get("Effect", "Allow"))
        acts = as_list(st.get("Action"))
        not_acts = as_list(st.get("NotAction"))
        res = as_list(st.get("Resource")) or ["*"]
        if effect != "Allow":
            continue
        all_actions.extend(x.lower() for x in acts)
        for act in acts:
            if act == "*":
                findings.append({"rule": "action_wildcard", "severity": "critical", "statement": i, "detail": 'Allow Action "*"：等价管理员'})
            elif act.endswith(":*"):
                findings.append({"rule": "action_wildcard", "severity": "high", "statement": i, "detail": 'Allow "%s"（整服务通配）' % act})
        if not_acts:
            findings.append({"rule": "not_action", "severity": "medium", "statement": i, "detail": "使用 NotAction（黑名单式放行除 %s 外的一切动作，常被忽略）" % ", ".join(not_acts[:5])})
            all_actions.extend(x.lower() for x in not_acts)
        for r in res:
            if r == "*":
                findings.append({"rule": "resource_wildcard", "severity": "high", "statement": i, "detail": 'Allow Resource "*"：对全部资源生效'})
        # PassRole 组合（只在显式动作上判定；"*" / "svc:*" 归 action_wildcard，不算组合）
        has_passrole = any(x == "iam:PassRole" for x in acts)
        partner = [p for p in PASSROLE_PARTNERS if any(x == p for x in acts)]
        if has_passrole and partner:
            findings.append({"rule": "passrole_chain", "severity": "high", "statement": i,
                             "detail": "iam:PassRole + %s：可把高权限角色传给新建资源 → 经典提权组合" % ", ".join(sorted(set(partner)))})
        for act in acts:
            # 只在精确动作名上匹配（"*" / "svc:*" 已由 action_wildcard 单独报告，不再逐条展开成几十条 privilege_actions）
            matched_ha = [ha for ha in HIGH_ACTIONS if act == ha]
            if matched_ha:
                sev = "high"
                extra = ""
                if any(x.lower() == "sts:assumerole" for x in matched_ha) and "Condition" not in st:
                    findings.append({"rule": "assume_role_unconditional", "severity": "medium", "statement": i,
                                     "detail": "sts:AssumeRole 无 Condition：可无附加条件扮演目标角色"})
                    extra = "（且无 Condition）"
                findings.append({"rule": "privilege_actions", "severity": sev, "statement": i,
                                 "detail": "权限提升/持久化动作: %s%s" % (", ".join(matched_ha), extra)})
    sim = None
    if a.action.strip():
        act, res = a.action.strip(), a.resource.strip() or "*"
        denied, allowed, matched = False, False, []
        for i, st in enumerate(stmts):
            if not isinstance(st, dict):
                continue
            effect = str(st.get("Effect", "Allow"))
            acts = as_list(st.get("Action"))
            res_list = as_list(st.get("Resource")) or ["*"]
            hit_a = any(match_action(p, act) for p in acts)
            hit_r = any(fnmatch.fnmatchcase(res, p) for p in res_list)
            if effect == "Deny" and hit_a and hit_r:
                denied = True
            elif effect == "Allow" and hit_a and hit_r:
                allowed = True
                matched.append(i)
        sim = {"action": act, "resource": res, "allowed": bool(allowed and not denied), "explicit_deny": denied, "matched_statements": matched}
    counts = {"critical": sum(1 for f in findings if f["severity"] == "critical"), "high": sum(1 for f in findings if f["severity"] == "high"),
              "medium": sum(1 for f in findings if f["severity"] == "medium")}
    log = ["[IAM 策略体检] %d 条 statement，%d 条发现（critical %d / high %d / medium %d）" % (len(stmts), len(findings), counts["critical"], counts["high"], counts["medium"])]
    for f_ in findings[:30]:
        log.append("  [%s] #%d %-24s %s" % (f_["severity"], f_["statement"], f_["rule"], f_["detail"]))
    if not findings:
        log.append("  未命中通配/提权组合类风险规则")
    if sim:
        log.append("  模拟 %s on %s → %s%s" % (sim["action"], sim["resource"], "ALLOW" if sim["allowed"] else "DENY",
                                               "（显式 Deny）" if sim["explicit_deny"] else ("（命中 statement %s）" % sim["matched_statements"] if sim["matched_statements"] else "")))
    out = {"ok": True, "statement_count": len(stmts), "finding_count": len(findings), "counts": counts, "findings": findings, "simulate": sim}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())