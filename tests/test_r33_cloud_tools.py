#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r33_cloud_tools.py — 第 33 轮（v1.4.0）：Cloud 云安全 8→12（新子类 122_cloud_govern「策略与 CI 治理」4 个脚本）行为测试。

新增 4 个原创 stdlib 静态审计脚本：
  cloud_k8s_netpol_audit / cloud_trust_policy / cloud_ci_secrets / cloud_oss_policy
覆盖 manifest 注册（305 tools / cloud 12 / 3 子类×4）、各脚本命中规则、干净输入 verdict=clean、坏输入退出 2、乱参无 Traceback。
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD = os.path.join(ROOT, "scripts", "cloud")
MANIFEST = os.path.join(ROOT, "scripts", "manifest.json")
TMP = tempfile.mkdtemp(prefix="ctfkit-r33-cloud-")


def tmp(name, content=None):
    p = os.path.join(TMP, name)
    if content is not None:
        with open(p, "w", encoding="utf-8") as f:
            f.write(content if isinstance(content, str) else json.dumps(content, ensure_ascii=False))
    return p


def run(script, *args, with_json=True, timeout=30):
    cmd = [sys.executable, os.path.join(CLOUD, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def test_manifest_cloud_expansion():
    m = json.load(open(MANIFEST, encoding="utf-8"))
    ts = m["tools"]
    assert len(ts) >= 305 and tuple(int(x) for x in m["app"]["version"].split(".")) >= (1, 4, 0)
    cloud = [t for t in ts if t["category"] == "cloud"]
    assert len(cloud) == 12, len(cloud)
    assert all(t["id"].startswith("cloud_") for t in cloud)
    gov = [t for t in cloud if t["group"] == "122_cloud_govern"]
    assert [t["id"] for t in gov] == ["cloud_k8s_netpol_audit", "cloud_trust_policy", "cloud_ci_secrets", "cloud_oss_policy"], [t["id"] for t in gov]
    groups = [t["group"] for t in cloud]
    assert groups == ["120_cloud_recon"] * 4 + ["121_cloud_workload"] * 4 + ["122_cloud_govern"] * 4
    for t in cloud:
        assert t["status"] == "ready" and t["checksum"] and os.path.isfile(os.path.join(ROOT, "scripts", t["entry"])), t["id"]
        assert t["network"] is False, t["id"]


def test_k8s_netpol_audit():
    bad = {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "wide"},
        "spec": {
            "podSelector": {}, "policyTypes": ["Ingress"],
            "ingress": [
                {"ports": [{"protocol": "TCP"}]},
                {"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"port": 80, "endPort": 5000}]},
            ],
        },
    }
    p = tmp("netpol_bad.json", [bad])
    j = run_json("cloud_k8s_netpol_audit.py", "--file", p)
    assert j["ok"] and j["policy_count"] == 1 and j["format"] == "json"
    assert {"np_empty_pod_selector", "np_no_egress_control", "np_ingress_allow_all", "np_wide_cidr", "np_all_ports", "np_wide_port_range"} <= set(j["rules_hit"]), j["rules_hit"]
    assert j["counts"]["high"] >= 2 and j["verdict"] == "high", j
    # 干净策略
    clean = {
        "kind": "NetworkPolicy", "metadata": {"name": "tight"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "web"}}, "policyTypes": ["Ingress", "Egress"],
            "ingress": [{"from": [{"podSelector": {"matchLabels": {"role": "front"}}}], "ports": [{"protocol": "TCP", "port": 80}]}],
            "egress": [{"to": [{"ipBlock": {"cidr": "10.0.0.0/8"}}], "ports": [{"protocol": "TCP", "port": 443}]}],
        },
    }
    jc = run_json("cloud_k8s_netpol_audit.py", "--file", tmp("netpol_clean.json", clean))
    assert jc["finding_count"] == 0 and jc["verdict"] == "clean", jc
    # YAML 文本启发式
    yml = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: yaml-wide
spec:
  podSelector: {}
  ingress:
    - {}
    - from:
        - ipBlock:
            cidr: 0.0.0.0/0
"""
    jy = run_json("cloud_k8s_netpol_audit.py", "--file", tmp("netpol.yaml", yml))
    assert jy["format"] == "yaml" and jy["policy_count"] == 1
    assert {"np_empty_pod_selector", "np_wide_cidr", "np_allow_all_rule", "np_missing_policy_types"} <= set(jy["rules_hit"]), jy["rules_hit"]
    # 错误输入
    assert run_json("cloud_k8s_netpol_audit.py", expect=2)["ok"] is False
    assert run_json("cloud_k8s_netpol_audit.py", "--file", os.path.join(TMP, "nope.json"), expect=2)["ok"] is False


def test_trust_policy_audit():
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"Service": "*"}, "Action": "sts:AssumeRole",
         "Condition": {"StringLike": {"aws:PrincipalArn": "*"}}},
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "*",
         "Condition": {"StringEquals": {"sts:ExternalId": "abc"}}},
    ]}
    j = run_json("cloud_trust_policy.py", "--file", tmp("trust.json", doc), "--account", "111122223333")
    assert j["ok"] and j["statement_count"] == 4
    want = {"trust_principal_wildcard", "trust_missing_external_id", "trust_account_root", "trust_cross_account",
            "trust_action_wildcard", "trust_public_service", "trust_condition_wildcard"}
    assert want <= set(j["rules_hit"]), (want - set(j["rules_hit"]), j["rules_hit"])
    assert j["counts"]["high"] >= 2 and j["verdict"] == "high"
    # 包裹格式 + 干净策略（同账号具体角色 + ExternalId）
    clean = {"RoleName": "ci-role", "AssumeRolePolicyDocument": {"Statement": {
        "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/ci-runner"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "xyz-123"}}}}}
    jc = run_json("cloud_trust_policy.py", "--file", tmp("trust_clean.json", clean), "--account", "111122223333")
    assert jc["finding_count"] == 0 and jc["verdict"] == "clean", jc
    # 错误输入
    assert run_json("cloud_trust_policy.py", expect=2)["ok"] is False
    assert run_json("cloud_trust_policy.py", "--file", tmp("bad.json", "{oops"), expect=2)["ok"] is False


def test_ci_secrets_scan():
    wf = """name: ci
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@main
      - run: echo ${{ github.event.issue.title }}
        env:
          AWS_ACCESS_KEY_ID: AKIAIOSFODNN7EXAMPLE
          TOKEN: ghp_abcdefghijklmnopqrstuvwxyz0123456789
          password: SuperSecret123
      - uses: org/repo/.github/workflows/x.yml@v1
        secrets: inherit
  release:
    permissions:
      contents: write
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
    p = tmp("ci.yml", wf)
    j = run_json("cloud_ci_secrets.py", "--file", p)
    assert j["ok"] and j["file_count"] == 1 and j["finding_count"] >= 8
    want = {"ci_hardcoded_aws_key", "ci_hardcoded_token", "ci_hardcoded_password", "ci_permissions_write_all",
            "ci_permissions_contents_write", "ci_pull_request_target", "ci_script_injection",
            "ci_unpinned_action", "ci_secrets_inherit", "ci_self_hosted_runner"}
    assert want <= set(j["rules_hit"]), (want - set(j["rules_hit"]), j["rules_hit"])
    assert j["verdict"] == "high" and j["counts"]["high"] >= 5
    # 干净 workflow + --dir
    d = os.path.join(TMP, "cleanwf")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "a.yml"), "w", encoding="utf-8").write(
        "name: safe\non: [push]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n      - run: echo hi\n")
    jc = run_json("cloud_ci_secrets.py", "--dir", d)
    assert jc["file_count"] == 1 and jc["finding_count"] == 0 and jc["verdict"] == "clean", jc
    # 错误输入
    assert run_json("cloud_ci_secrets.py", expect=2)["ok"] is False
    assert run_json("cloud_ci_secrets.py", "--dir", os.path.join(TMP, "nope"), expect=2)["ok"] is False


def test_oss_policy_audit():
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"], "Resource": "*"},
        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*",
         "Condition": {"StringEquals": {"aws:SourceIp": "0.0.0.0/0"}}},
    ]}
    j = run_json("cloud_oss_policy.py", "--file", tmp("oss.json", doc))
    assert j["ok"] and j["statement_count"] == 2
    want = {"oss_public_principal", "oss_public_write", "oss_public_read", "oss_public_list", "oss_missing_condition", "oss_condition_wide"}
    assert want <= set(j["rules_hit"]), (want - set(j["rules_hit"]), j["rules_hit"])
    assert j["verdict"] == "high"
    # ACL 字段 + public access block 关闭
    acl = {"Bucket": "demo", "ACL": "public-read", "blockPublicAcls": False, "restrictPublicBuckets": "false"}
    ja = run_json("cloud_oss_policy.py", "--file", tmp("acl.json", acl))
    assert {"oss_public_acl", "oss_public_access_block_off"} <= set(ja["rules_hit"]), ja["rules_hit"]
    # 文本 ACL
    jt = run_json("cloud_oss_policy.py", "--file", tmp("acl.txt", "x-amz-acl: public-read-write\n"))
    assert "oss_public_acl" in jt["rules_hit"] and jt["verdict"] == "high"
    # 干净策略
    clean = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/app"},
                            "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}
    jc = run_json("cloud_oss_policy.py", "--file", tmp("oss_clean.json", clean))
    assert jc["finding_count"] == 0 and jc["verdict"] == "clean", jc
    # 错误输入
    assert run_json("cloud_oss_policy.py", expect=2)["ok"] is False
    assert run_json("cloud_oss_policy.py", "--file", os.path.join(TMP, "missing.json"), expect=2)["ok"] is False


def test_cloud_new_scripts_fuzz_no_traceback():
    scripts = ["cloud_k8s_netpol_audit.py", "cloud_trust_policy.py", "cloud_ci_secrets.py", "cloud_oss_policy.py"]
    for s in scripts:
        for args in ([], ["--file", os.path.join(TMP, "missing.json")], ["--dir", os.path.join(TMP, "missingdir")],
                     ["--file", tmp("garbage.bin", "\x00\x01{{{")], ["--file", tmp("empty.json", "")]):
            code, out, err = run(s, *args)
            assert code in (0, 1, 2), (s, args, code)
            assert "Traceback (most recent call last):" not in err, (s, args, err[-300:])
            j = json.loads(out) if out.strip() else {"ok": "no-stdout"}
            assert isinstance(j, dict)


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn(); passed += 1; print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e)); print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())