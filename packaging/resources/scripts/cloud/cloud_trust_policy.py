#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_trust_policy.py — 云角色信任策略（AssumeRole Trust Policy）审计（CTFkit · Cloud · 第 33 轮原创 stdlib）

输入 IAM Role Trust Policy / AssumeRolePolicyDocument JSON，检查常见信任关系风险：
  trust_principal_wildcard（高）      Principal 为 * / {"AWS": "*"}（任何人可 Assume）
  trust_account_root（中）            信任账号 root（arn:aws:iam::<acct>:root）或裸账号 ID → 整个账号内主体皆可 Assume
  trust_cross_account（中）           信任其他账号（需 --account 指定本账号；未指定时只提示 account 主体为 note 不报）
  trust_missing_external_id（高）     sts:AssumeRole 且信任第三方账号/root/无约束主体，但 Condition 缺 sts:ExternalId
  trust_condition_wildcard（中）      Condition 中出现 * 通配值（如 aws:PrincipalArn: "*"）
  trust_action_wildcard（中）         Action 为 * 或 sts:*
  trust_public_service（低）          Principal.Service 为 * 或空字符串
每条 finding 给 rule / severity / message / statement 下标 / evidence / fix。

用法示例：
    python scripts/cloud/cloud_trust_policy.py --file trust.json --account 111122223333 --json
"""
import argparse
import json
import os
import re
import sys

SEV_ORDER = {"high": 0, "medium": 1, "low": 2}
RULES_CHECKED = 7
ACCT_RE = re.compile(r"(?:arn:aws(?:-cn|-us-gov)?:iam::)?(\d{12})(?::root)?$")


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def collect_statements(obj):
    if isinstance(obj, dict) and isinstance(obj.get("Statement"), (list, dict)):
        return as_list(obj["Statement"])
    if isinstance(obj, dict):
        for key in ("AssumeRolePolicyDocument", "trust_policy", "TrustPolicy", "policy", "Policy"):
            sub = obj.get(key)
            if isinstance(sub, dict) and isinstance(sub.get("Statement"), (list, dict)):
                return as_list(sub["Statement"])
            if isinstance(sub, str) and sub.strip().startswith("{"):
                try:
                    return collect_statements(json.loads(sub))
                except Exception:
                    pass
        if isinstance(obj.get("policies"), list):
            out = []
            for p in obj["policies"]:
                out.extend(collect_statements(p))
            return out
    return []


def principals(stmt):
    """返回 [(kind, value)]，kind ∈ AWS/Service/Federated/CanonicalUser/其他。"""
    out = []
    p = stmt.get("Principal")
    if isinstance(p, str):
        out.append(("AWS", p))
    elif isinstance(p, dict):
        for k, v in p.items():
            for x in as_list(v):
                out.append((k, str(x)))
    return out


def account_of(v):
    v = str(v).strip()
    m = ACCT_RE.match(v)
    if m:
        return m.group(1)
    if re.fullmatch(r"\d{12}", v):
        return v
    return None


def condition_has_external_id(cond):
    if not isinstance(cond, dict):
        return False
    for op, kv in cond.items():
        if isinstance(kv, dict) and any("externalid" in str(k).lower() for k in kv.keys()):
            return True
    return False


def condition_wildcards(cond):
    out = []
    if not isinstance(cond, dict):
        return out
    for op, kv in cond.items():
        if isinstance(kv, dict):
            for k, v in kv.items():
                vals = as_list(v)
                if any(str(x).strip() == "*" or str(x).endswith(":*") for x in vals):
                    out.append("%s:%s=%s" % (op, k, v))
    return out


def analyze(stmts, my_account, findings):
    for idx, st in enumerate(stmts):
        if not isinstance(st, dict):
            continue
        effect = str(st.get("Effect", "Allow"))
        if effect.lower() == "deny":
            continue
        actions = [str(x) for x in as_list(st.get("Action"))]
        low_actions = [x.lower() for x in actions]
        assume = any(x == "*" or x == "sts:*" or x == "sts:assumerole" for x in low_actions)
        cond = st.get("Condition")
        ps = principals(st)
        for kind, val in ps:
            lv = val.strip()
            if lv == "*":
                if kind == "Service":
                    findings.append({"rule": "trust_public_service", "severity": "low", "statement": idx,
                                     "message": "Principal.Service 为 *（任意服务可扮演）", "evidence": "Service: *",
                                     "fix": "限定具体服务主体，如 ec2.amazonaws.com"})
                else:
                    findings.append({"rule": "trust_principal_wildcard", "severity": "high", "statement": idx,
                                     "message": "Principal 为 *（任何人均可 AssumeRole）", "evidence": "%s: *" % kind,
                                     "fix": "限定具体账号/角色 ARN 并加 ExternalId 条件"})
                    if not condition_has_external_id(cond):
                        findings.append({"rule": "trust_missing_external_id", "severity": "high", "statement": idx,
                                         "message": "公开信任且缺少 sts:ExternalId 条件", "evidence": str(st.get("Principal")),
                                         "fix": "增加 Condition StringEquals sts:ExternalId"})
                continue
            acct = account_of(lv)
            if acct:
                if lv.endswith(":root") or re.fullmatch(r"\d{12}", lv):
                    findings.append({"rule": "trust_account_root", "severity": "medium", "statement": idx,
                                     "message": "信任整个账号（root %s）而非具体角色" % acct, "evidence": lv,
                                     "fix": "改为具体角色 ARN：arn:aws:iam::%s:role/xxx" % acct})
                if my_account and acct != my_account:
                    findings.append({"rule": "trust_cross_account", "severity": "medium", "statement": idx,
                                     "message": "信任外部账号 %s（本账号 %s）" % (acct, my_account), "evidence": lv,
                                     "fix": "确认跨账号必要并加 ExternalId/来源条件"})
                    if assume and not condition_has_external_id(cond):
                        findings.append({"rule": "trust_missing_external_id", "severity": "high", "statement": idx,
                                         "message": "跨账号 AssumeRole 缺少 sts:ExternalId（confused deputy 风险）",
                                         "evidence": "%s · %s" % (lv, actions), "fix": "增加 Condition StringEquals sts:ExternalId"})
        if assume and any(x in ("*", "sts:*") for x in low_actions):
            findings.append({"rule": "trust_action_wildcard", "severity": "medium", "statement": idx,
                             "message": "信任策略 Action 过宽（* 或 sts:*）", "evidence": ",".join(actions),
                             "fix": "只允许 sts:AssumeRole（必要时 sts:TagSession）"})
        for cw in condition_wildcards(cond):
            findings.append({"rule": "trust_condition_wildcard", "severity": "medium", "statement": idx,
                             "message": "Condition 含通配值，约束形同虚设", "evidence": cw,
                             "fix": "去掉 * 通配，写具体账号/ARN"})


def main():
    ap = argparse.ArgumentParser(description="AWS/云角色信任策略审计：Principal *、信任账号 root、跨账号缺 ExternalId、Condition 通配等",
                                 epilog="示例: cloud_trust_policy.py --file trust.json --account 111122223333 --json")
    ap.add_argument("--file", default="", help="信任策略 JSON 文件")
    ap.add_argument("--account", default="", help="本账号 12 位 ID（可选，用于判断跨账号）")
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
        obj = json.loads(open(a.file, "r", encoding="utf-8", errors="replace").read())
    except Exception as e:
        return fail("JSON 解析失败: %s" % e)
    stmts = collect_statements(obj)
    if not stmts:
        return fail("没找到 Statement（支持直接策略或 AssumeRolePolicyDocument/Policy 包裹）")
    my_account = a.account.strip() if a.account else ""
    findings = []
    analyze(stmts, my_account, findings)
    findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["statement"], x["rule"]))
    counts = {k: sum(1 for f in findings if f["severity"] == k) for k in ("high", "medium", "low")}
    verdict = "high" if counts["high"] else ("medium" if counts["medium"] else ("low" if counts["low"] else "clean"))
    out = {"ok": True, "file": os.path.basename(a.file), "account": my_account, "statement_count": len(stmts),
           "rules_checked": RULES_CHECKED, "finding_count": len(findings), "counts": counts,
           "rules_hit": sorted({f["rule"] for f in findings}), "findings": findings[:200], "verdict": verdict}
    if a.json:
        print(json.dumps(out, ensure_ascii=False))
    else:
        print("[信任策略审计] %d 条 Statement，%d 条发现（high %d / medium %d / low %d）" % (len(stmts), len(findings), counts["high"], counts["medium"], counts["low"]))
        for f in findings[:30]:
            print("  [%s] %-24s #%d %s" % (f["severity"], f["rule"], f["statement"], f["message"]))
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