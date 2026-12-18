#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_k8s_rbac.py — Kubernetes RBAC 体检：谁能对什么资源做什么（Role/ClusterRole + Binding → 主体·权限·风险 + 可达性查询）（CTFkit · Cloud 原创 · 第 23 轮）

输入（JSON，推荐 `kubectl get role,clusterrole,rolebinding,clusterrolebinding -o json` 得到的 List，或单个对象，或对象数组）：
  Role / ClusterRole：rules[{apiGroups, resources, resourceNames, verbs, nonResourceURLs}]
  RoleBinding / ClusterRoleBinding：roleRef{kind, name}、subjects[{kind, name, namespace}]
风险规则（每条给 binding 名、主体、原因）：
  cluster_admin（critical）：roleRef 指向 cluster-admin；
  wildcard_verbs（critical）：verbs 含 "*"；wildcard_resources（high）：resources 含 "*"；
  secrets_read（high）：能 get/list/watch secrets（可读集群/SA token 凭证）；
  pods_exec（high）：pods/exec create（进容器）；privilege_escalation（high）：verbs 含 escalate/bind/impersonate 或 resources 含 clusterrolebindings/roles；
  broad_group（high）：subject 是 system:authenticated / system:unauthenticated 组。
--subject <如 system:serviceaccount:default:app> --verb get --resource secrets：查询该主体是否能做——遍历 binding 里 subject 匹配
（ServiceAccount → system:serviceaccount:<ns>:<name>；Group → group 原名；User → user 原名 或 <name>），再按 roleRef 找到 role，检查 rules（verb/resource 支持 "*"）。

用法示例：
    python scripts/cloud/cloud_k8s_rbac.py --file rbac.json --subject system:serviceaccount:default:app --verb get --resource secrets --json
"""
import argparse
import json
import os
import sys


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [str(v)]


def subject_str(s) -> str:
    kind = str(s.get("kind", ""))
    name = str(s.get("name", ""))
    if kind == "ServiceAccount":
        return "system:serviceaccount:%s:%s" % (s.get("namespace", "default"), name)
    if kind == "Group":
        return name
    if kind == "User":
        return name
    return kind.lower() + ":" + name


def main():
    ap = argparse.ArgumentParser(description="Kubernetes RBAC 体检：Binding→主体/角色/规则/风险 + --subject/--verb/--resource 可达性查询",
                                 epilog="示例: cloud_k8s_rbac.py --file rbac.json --subject system:serviceaccount:default:app --verb get --resource secrets --json")
    ap.add_argument("--file", required=True, help="rbac JSON（kubectl -o json 输出：List 或单个对象/数组）")
    ap.add_argument("--subject", default="", help="查询：主体（如 system:serviceaccount:default:app / 用户 / 组名）")
    ap.add_argument("--verb", default="", help="查询：动词（get/list/create/...）")
    ap.add_argument("--resource", default="", help="查询：资源（secrets/pods/pods/exec/...）")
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
    if isinstance(doc, dict) and doc.get("kind") == "List":
        items = doc.get("items", [])
    elif isinstance(doc, list):
        items = doc
    elif isinstance(doc, dict) and doc.get("kind"):
        items = [doc]
    else:
        return fail("需要 kind=List / 单个 K8s 对象 / 对象数组")
    roles, bindings = {}, []
    for it in items:
        if not isinstance(it, dict):
            continue
        kind = it.get("kind")
        meta = it.get("metadata") or {}
        name = meta.get("name", "?")
        ns = meta.get("namespace") or ""
        if kind in ("Role", "ClusterRole"):
            rules = []
            for r in it.get("rules") or []:
                rules.append({"apiGroups": as_list(r.get("apiGroups")), "resources": as_list(r.get("resources")),
                              "verbs": as_list(r.get("verbs")), "resourceNames": as_list(r.get("resourceNames")),
                              "nonResourceURLs": as_list(r.get("nonResourceURLs"))})
            roles[(kind, ns if kind == "Role" else "", name)] = rules
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            bindings.append({"kind": kind, "name": name, "namespace": ns, "roleRef": it.get("roleRef") or {}, "subjects": it.get("subjects") or []})
    findings, out_bindings = [], []
    for b in bindings:
        rr = b["roleRef"]
        rk = "Role" if rr.get("kind") == "Role" else "ClusterRole"
        rns = b["namespace"] if rk == "Role" and b["kind"] == "RoleBinding" else ""
        rules = roles.get((rk, rns, rr.get("name", "")), None)
        if rules is None and rk == "Role":
            rules = roles.get(("Role", "", rr.get("name", "")), None)
        subjects = [subject_str(s) for s in b["subjects"]]
        risks = []

        def add(rule, sev, detail):
            risks.append({"rule": rule, "severity": sev, "detail": detail})
            findings.append({"rule": rule, "severity": sev, "binding": b["name"], "subjects": subjects, "detail": detail})
        if rr.get("name") == "cluster-admin":
            add("cluster_admin", "critical", "绑定到 cluster-admin（等同集群管理员）")
        for s in subjects:
            if s in ("system:authenticated", "system:unauthenticated"):
                add("broad_group", "high", "主体 %s 覆盖所有已认证/未认证用户" % s)
        for r in rules or []:
            verbs, res = r["verbs"], r["resources"]
            if "*" in verbs:
                add("wildcard_verbs", "critical", "verbs 含 *（%s）" % (", ".join(res) or "-"))
            if "*" in res:
                add("wildcard_resources", "high", "resources 含 *")
            if any(x == "secrets" or x == "secrets/*" for x in res) and any(v in ("get", "list", "watch", "*") for v in verbs):
                add("secrets_read", "high", "可读 secrets（能拿 ServiceAccount token / 各类凭证）")
            if any(x.startswith("pods/exec") for x in res) and any(v in ("create", "*") for v in verbs):
                add("pods_exec", "high", "可 pods/exec create（进入容器执行命令）")
            if any(v in ("escalate", "bind", "impersonate", "*") for v in verbs) and any(v in ("escalate", "bind", "impersonate") for v in verbs):
                add("privilege_escalation", "high", "verbs 含 escalate/bind/impersonate（RBAC 提权原语）")
            if any(x in ("clusterrolebindings", "roles", "rolebindings", "clusterroles") for x in res) and any(v in ("create", "update", "patch", "*") for v in verbs):
                add("rbac_write", "high", "可写 RBAC 对象（roles/bindings）→ 可自授任意权限")
        out_bindings.append({"binding": b["name"], "binding_kind": b["kind"], "namespace": b["namespace"] or None,
                             "role": "%s/%s" % (rr.get("kind", "?"), rr.get("name", "?")), "subjects": subjects,
                             "rule_count": len(rules or []), "rules": rules or [], "risks": risks})
    check = None
    if a.subject.strip() and a.verb.strip() and a.resource.strip():
        subj, verb, res = a.subject.strip(), a.verb.strip(), a.resource.strip()
        via, allowed = [], False
        for b in bindings:
            if subj not in [subject_str(s) for s in b["subjects"]]:
                continue
            rr = b["roleRef"]
            rk = "Role" if rr.get("kind") == "Role" else "ClusterRole"
            rns = b["namespace"] if rk == "Role" else ""
            rules = roles.get((rk, rns, rr.get("name", "")), None)
            if rules is None and rk == "Role":
                rules = roles.get(("Role", "", rr.get("name", "")), None)
            for r in rules or []:
                res_ok = any(x == "*" or x == res or (x == res + "/*") for x in r["resources"])
                verb_ok = any(v == "*" or v == verb for v in r["verbs"])
                if res_ok and verb_ok:
                    allowed = True
                    via.append(b["name"])
        check = {"subject": subj, "verb": verb, "resource": res, "allowed": allowed, "via": via}
    counts = {"critical": sum(1 for f in findings if f["severity"] == "critical"), "high": sum(1 for f in findings if f["severity"] == "high")}
    log = ["[K8s RBAC] %d 个角色 / %d 个绑定；风险发现 %d 条（critical %d / high %d）" % (len(roles), len(bindings), len(findings), counts["critical"], counts["high"])]
    for b in out_bindings:
        log.append("  %-28s → %-24s 主体: %s%s" % (b["binding"], b["role"], ", ".join(b["subjects"]) or "-",
                                                 ("  风险: " + ", ".join(sorted({r["rule"] for r in b["risks"]}))) if b["risks"] else ""))
    if check:
        log.append("  查询 %s %s %s → %s%s" % (check["subject"], check["verb"], check["resource"], "允许 ✓" if check["allowed"] else "未授权 ✗",
                                              (" via " + ", ".join(check["via"])) if check["via"] else ""))
    out = {"ok": True, "role_count": len(roles), "binding_count": len(bindings), "bindings": out_bindings,
           "finding_count": len(findings), "counts": counts, "findings": findings, "check": check}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())