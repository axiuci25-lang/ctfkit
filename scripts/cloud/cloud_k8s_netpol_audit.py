#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_k8s_netpol_audit.py — Kubernetes NetworkPolicy 体检（CTFkit · Cloud · 第 33 轮原创 stdlib）

支持 JSON（单个/数组/List items）与 YAML 文本（正则启发式）两种输入，检查常见网络策略风险：
  np_empty_pod_selector（中）  podSelector 为 {} → 策略作用于 namespace 内所有 Pod，范围过大
  np_missing_policy_types（低） 未声明 policyTypes
  np_no_egress_control（中）    policyTypes 不含 Egress（出站默认全通）
  np_ingress_allow_all（高）    ingress 规则没有 from（或空规则 {}）→ 允许所有来源
  np_egress_allow_all（中）     egress 规则没有 to（或空规则 {}）→ 允许访问任意目标
  np_wide_cidr（高）            ipBlock.cidr 为 0.0.0.0/0 或 ::/0
  np_all_ports（中）            端口规则没有 port（放通全部端口）
  np_wide_port_range（中）      endPort - port > 1024（端口范围过宽）

用法示例：
    python scripts/cloud/cloud_k8s_netpol_audit.py --file netpol.json --json
"""
import argparse
import json
import os
import re
import sys

SEV_ORDER = {"high": 0, "medium": 1, "low": 2}
RULES_CHECKED = 8


def add(findings, rule, sev, msg, fix, evidence="", line=0, policy=""):
    findings.append({"rule": rule, "severity": sev, "message": msg, "fix": fix,
                     "evidence": evidence[:120], "line": line, "policy": policy})


def analyze_json_doc(item, idx, findings):
    if not isinstance(item, dict) or item.get("kind") != "NetworkPolicy":
        return
    name = (item.get("metadata") or {}).get("name") or ("policy-%d" % (idx + 1))
    spec = item.get("spec") or {}
    pt = spec.get("policyTypes") or []
    sel = spec.get("podSelector")
    if isinstance(sel, dict) and not sel:
        add(findings, "np_empty_pod_selector", "medium", "podSelector 为 {}，策略影响整个 namespace 所有 Pod", "用 matchLabels 精确选择目标 Pod", "podSelector: {}", 0, name)
    if not pt:
        add(findings, "np_missing_policy_types", "low", "未声明 policyTypes，隔离方向不明确", "显式写 policyTypes: [Ingress] / [Ingress, Egress]", "policyTypes 缺失", 0, name)
    elif "Egress" not in pt:
        add(findings, "np_no_egress_control", "medium", "policyTypes 不含 Egress，出站流量默认不受限", "需要限制出站时加入 Egress 并写 egress 规则", str(pt), 0, name)
    for kind, rk_allow, rk_wide in (("ingress", "np_ingress_allow_all", "np_wide_cidr"), ("egress", "np_egress_allow_all", "np_wide_cidr")):
        rules = spec.get(kind)
        if not isinstance(rules, list):
            continue
        peer_key = "from" if kind == "ingress" else "to"
        for i, r in enumerate(rules):
            if not isinstance(r, dict) or not r.get(peer_key):
                if kind == "ingress":
                    add(findings, "np_ingress_allow_all", "high", "ingress 规则缺少 from（允许所有来源）", "在 from 里限定 podSelector/namespaceSelector/ipBlock", json.dumps(r, ensure_ascii=False), i + 1, name)
                else:
                    add(findings, "np_egress_allow_all", "medium", "egress 规则缺少 to（允许访问任意目标）", "在 to 里限定目标网段/服务", json.dumps(r, ensure_ascii=False), i + 1, name)
            for peer in (r.get(peer_key) or []) if isinstance(r, dict) else []:
                if isinstance(peer, dict):
                    cidr = (peer.get("ipBlock") or {}).get("cidr", "") if isinstance(peer.get("ipBlock"), dict) else ""
                    if cidr.endswith("/0"):
                        add(findings, "np_wide_cidr", "high", "ipBlock.cidr=%s 放通全部 IPv4/IPv6" % cidr, "收窄到具体网段/32", cidr, i + 1, name)
            for p in (r.get("ports") or []) if isinstance(r, dict) else []:
                if isinstance(p, dict):
                    if "port" not in p or p.get("port") in (None, ""):
                        add(findings, "np_all_ports", "medium", "端口规则未指定 port（放通全部端口）", "明确 protocol 与 port", json.dumps(p, ensure_ascii=False), i + 1, name)
                    elif p.get("endPort"):
                        try:
                            if int(p["endPort"]) - int(p["port"]) > 1024:
                                add(findings, "np_wide_port_range", "medium", "端口范围过宽（%s-%s）" % (p["port"], p["endPort"]), "只开放必要端口区间", json.dumps(p, ensure_ascii=False), i + 1, name)
                        except Exception:
                            pass
            if isinstance(r, dict) and r == {}:
                pass
            if rules == [{}] and kind == "ingress":
                pass


def analyze_yaml_text(text, findings):
    policy_count = len(re.findall(r"(?m)^\s*kind:\s*NetworkPolicy\s*$", text))
    if not policy_count:
        return 0
    def add_re(rule, sev, rx, msg, fix):
        for m in re.finditer(rx, text, re.M | re.S):
            line = text.count("\n", 0, m.start()) + 1
            add(findings, rule, sev, msg, fix, " ".join(m.group(0).split()), line, "yaml")
    add_re("np_empty_pod_selector", "medium", r"podSelector:\s*\{\s*\}", "podSelector 为 {}，策略影响整个 namespace", "用 matchLabels 精确选择 Pod")
    add_re("np_wide_cidr", "high", r"cidr:\s*['\"]?(?:0\.0\.0\.0/0|::/0)", "ipBlock.cidr 放通全部地址", "收窄 CIDR")
    add_re("np_allow_all_rule", "high", r"(?m)^\s*-\s*\{\s*\}\s*$", "空规则 {} 表示允许全部流量", "写明确的 from/to 与 ports")
    add_re("np_all_ports", "medium", r"(?m)^\s*-\s*\{\s*protocol:\s*(?:TCP|UDP|SCTP)\s*\}\s*$", "端口规则只有 protocol 没有 port（全部端口）", "明确 port")
    if not re.search(r"(?m)^\s*policyTypes:", text):
        line = text.count("\n", 0, text.find("kind: NetworkPolicy")) + 1
        add(findings, "np_missing_policy_types", "low", "未声明 policyTypes", "显式写 policyTypes", "policyTypes 缺失", line, "yaml")
    elif not re.search(r"Egress", text):
        line = text.count("\n", 0, text.find("policyTypes:")) + 1
        add(findings, "np_no_egress_control", "medium", "policyTypes 不含 Egress", "需要时加入 Egress 规则", "policyTypes", line, "yaml")
    return policy_count


def main():
    ap = argparse.ArgumentParser(description="Kubernetes NetworkPolicy 体检（JSON/YAML）：空选择器、允许全部、宽 CIDR、全端口、缺 Egress 等",
                                 epilog="示例: cloud_k8s_netpol_audit.py --file netpol.json --json")
    ap.add_argument("--file", default="", help="NetworkPolicy JSON 或 YAML 文件")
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
    policy_count = 0
    parsed_json = False
    try:
        obj = json.loads(text)
        parsed_json = True
        docs = obj if isinstance(obj, list) else ([obj] if isinstance(obj, dict) else [])
        if isinstance(obj, dict) and isinstance(obj.get("items"), list):
            docs = obj["items"]
        for i, item in enumerate(docs):
            if isinstance(item, dict) and item.get("kind") == "NetworkPolicy":
                policy_count += 1
                analyze_json_doc(item, i, findings)
    except Exception:
        parsed_json = False
    if not parsed_json:
        policy_count = analyze_yaml_text(text, findings)
    findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["line"], x["rule"]))
    counts = {k: sum(1 for f in findings if f["severity"] == k) for k in ("high", "medium", "low")}
    verdict = "high" if counts["high"] else ("medium" if counts["medium"] else ("low" if counts["low"] else "clean"))
    out = {"ok": True, "file": os.path.basename(a.file), "format": "json" if parsed_json else "yaml",
           "policy_count": policy_count, "rules_checked": RULES_CHECKED, "finding_count": len(findings),
           "counts": counts, "rules_hit": sorted({f["rule"] for f in findings}),
           "findings": findings[:200], "verdict": verdict}
    if a.json:
        print(json.dumps(out, ensure_ascii=False))
    else:
        print("[NetworkPolicy 体检] %d 个策略，%d 条发现（high %d / medium %d / low %d）" % (policy_count, len(findings), counts["high"], counts["medium"], counts["low"]))
        for f in findings[:30]:
            print("  [%s] %-24s %s" % (f["severity"], f["rule"], f["message"]))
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
        sys.exit(0 if False else 2)