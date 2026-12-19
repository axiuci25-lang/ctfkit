#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_manifest.py — scripts/manifest.json 的契约测试（只用标准库）。

运行：
    python tests/test_manifest.py
    python tests/test_manifest.py -v

检查项：
  T1 顶层结构（schema / app 身份 + 版本 1.6.0 / directions 十三方向）
  T2 工具数量：web=48 reverse=49 crypto/misc/ai_security 各 20（4 子类×5，第 34 轮各 +4）、pwn=20（4 子类×5，第 35 轮 +4）、traffic/forensics/kernel 各 20（4 子类×5）、blockchain=16（4 子类×4）、mobile=16（4 子类×4）、cloud=12（3 子类×4，第 33 轮 +策略与 CI 治理 4）、automation 50（含第 25 轮定时巡检 7 个 + 第 26 轮巡检增强 4 个 + 第 27 轮 3 个 + 第 31 轮学习·题解 4 个 + 第 42 轮运维/自愈等 10 个，共 331）；id 全局唯一；全部 ready；方向/子类连续成块
  T3 必填字段齐全且非空（含 source/author/license/changes —— 用户硬要求「需要注明」）
  T4 ready 工具：entry 文件存在、checksum = sha256(文件)
  T5 planned 工具：2026-12-17 第 17 轮后应为 0 个（全部 207 个 ready）；若有 planned，entry 为空、不带 checksum
  T6 args 归一化：类型合法、select 必须有 options、key 不重复
  T7 风险/网络/写盘三元组：类型合法；web 联网、reverse 不联网
  T8 scripts/{web,reverse,crypto,misc,pwn,ai_security,traffic,forensics,kernel,blockchain,mobile,cloud,automation} 下的 .py 脚本都能在 manifest 里找到对应 entry（无漏登记）
  T9 抽查：sqli-kit 的 flag_hunt 与 reverse-kit 的 magic_sniff 字段与旧 catalog 一致
"""
import argparse
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
MAN = os.path.join(SCRIPTS, "manifest.json")

VALID_TYPES = {"text", "textarea", "select", "check", "number", "file", "filelist"}
VALID_RISK = {"low", "medium", "high"}
CATS = ["web", "reverse", "crypto", "pwn", "ai_security", "misc", "traffic", "forensics", "kernel", "blockchain", "mobile", "cloud", "automation"]
NEW_DIRS_R14 = ["traffic", "forensics", "kernel"]
NEW_DIRS_R21 = ["blockchain", "mobile", "cloud"]  # 第 21 轮 blockchain → 第 22 轮 mobile → 第 23 轮 cloud
SUB_GROUPS_R21 = {"blockchain": ["100_bc_encode", "101_bc_key", "102_bc_tx", "103_bc_state"]}  # 第 21 轮 8 个（2 子类）→ 第 22 轮扩到 16 重排 4 子类×4
# 第 22 轮 mobile 首批 8（2 子类）→ 第 23 轮扩到 16（4 子类×4）；第 23 轮新方向 cloud 首批 8（2 子类×4）
SUB_GROUPS_R22_MOBILE = {"mobile": ["110_mobile_apk", "111_mobile_dex", "112_mobile_native", "113_mobile_forensics"],
                         "cloud": ["120_cloud_recon", "121_cloud_workload", "122_cloud_govern"]}
# 第 17 轮：三新方向各切 4 子类 × 4 工具（顺序即 manifest 中成块出现的顺序，客户端左列小标题依赖它连续）
SUB_GROUPS_R17 = {
    "traffic": ["30_traffic_pcap", "30_traffic_http", "30_traffic_proto", "30_traffic_detect"],
    "forensics": ["31_forensics_files", "31_forensics_system", "31_forensics_docs", "31_forensics_logs"],
    "kernel": ["32_kernel_basic", "32_kernel_plan", "32_kernel_sym", "32_kernel_rop"],
}
# 第 20 轮：crypto/misc/pwn/ai_security 各扩到 16 并切 4 子类×4
SUB_GROUPS_R20 = {
    "crypto": ["60_crypto_encode", "61_crypto_asym", "62_crypto_sym", "63_crypto_hash"],
    "misc": ["70_misc_file", "71_misc_stego", "72_misc_media", "73_misc_text"],
    "pwn": ["80_pwn_triage", "81_pwn_stack", "82_pwn_advanced", "83_pwn_fmt_shellcode"],
    "ai_security": ["90_ai_prompt", "91_ai_leak", "92_ai_rag_agent", "93_ai_supply"],
}


def load():
    with open(MAN, encoding="utf-8") as f:
        return json.load(f)


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def tools(m):
    return m["tools"]


def test_t1_top_structure():
    m = load()
    assert m["schema"] == 1
    app = m["app"]
    assert app["name"] == "CTFkit"
    assert app["package"] == "com.better.ctfkit"
    assert app["author"] == "axiuci"
    assert app["version"] == "1.11.0", app.get("version")
    assert [d["id"] for d in m["directions"]] == CATS
    assert all(d.get("name") and d.get("tagline") for d in m["directions"])


def test_t2_counts_and_unique_ids():
    m = load()
    ts = tools(m)
    ids = [t["id"] for t in ts]
    assert len(ids) == len(set(ids)), "id 重复: %r" % [i for i in ids if ids.count(i) > 1]
    by = {}
    for t in ts:
        by.setdefault(t["category"], []).append(t)
    assert sorted(by) == sorted(CATS), sorted(by)
    assert len(by["web"]) == 48, len(by["web"])
    assert len(by["reverse"]) == 49, len(by["reverse"])
    for c in ("pwn", "crypto", "misc", "ai_security"):
        assert len(by[c]) == 20, (c, len(by[c]))
    assert len(by["automation"]) == 50, len(by["automation"])
    for c in NEW_DIRS_R14:
        assert len(by[c]) == 20, (c, len(by[c]))  # 第 14 轮 4 → 15 轮 8 → 16 轮 12 → 17 轮 16 → 第 20 轮 20
        assert all(t["id"].startswith({"traffic": "traffic_", "forensics": "forensics_", "kernel": "kernel_"}[c]) for t in by[c]), c
        groups = [t["group"] for t in by[c]]
        assert set(groups) == set(SUB_GROUPS_R17[c]) and all(groups.count(g) == 5 for g in SUB_GROUPS_R17[c]), (c, groups)
        assert groups == sum(([g] * 5 for g in SUB_GROUPS_R17[c]), []), (c, groups)  # 子类成块且按固定顺序
    # 第 20 轮：crypto/misc/pwn/ai_security 各 4 子类×4；第 34 轮 crypto/misc/ai_security 各扩到 4 子类×5（pwn 仍 4×4）
    for c, subs in SUB_GROUPS_R20.items():
        per = 5
        groups = [t["group"] for t in by[c]]
        assert set(groups) == set(subs) and all(groups.count(g) == per for g in subs), (c, groups)
        assert groups == sum(([g] * per for g in subs), []), (c, groups)
    # 第 21/22 轮：blockchain 16 个（首批 8 → 扩到 16 重排 4 子类×4），id 前缀 bc_，成块
    assert len(by["blockchain"]) == 16, len(by["blockchain"])
    assert all(t["id"].startswith("bc_") for t in by["blockchain"]), [t["id"] for t in by["blockchain"]]
    bc_groups = [t["group"] for t in by["blockchain"]]
    assert bc_groups == sum(([g] * 4 for g in SUB_GROUPS_R21["blockchain"]), []), bc_groups
    # 第 22/23 轮：新方向 mobile 首批 8 → 扩到 16 重排 4 子类×4；第 23 轮新方向 cloud 首批 8（2 子类×4），id 前缀 mob_ / cloud_，成块
    assert len(by["mobile"]) == 16, len(by["mobile"])
    assert all(t["id"].startswith("mob_") for t in by["mobile"]), [t["id"] for t in by["mobile"]]
    mob_groups = [t["group"] for t in by["mobile"]]
    assert mob_groups == sum(([g] * 4 for g in SUB_GROUPS_R22_MOBILE["mobile"]), []), mob_groups
    assert len(by["cloud"]) == 12, len(by["cloud"])
    assert all(t["id"].startswith("cloud_") for t in by["cloud"]), [t["id"] for t in by["cloud"]]
    cloud_groups = [t["group"] for t in by["cloud"]]
    assert cloud_groups == sum(([g] * 4 for g in SUB_GROUPS_R22_MOBILE["cloud"]), []), cloud_groups
    assert len(ts) == 331
    # 方向连续成块（全部方向视图里方向大标题不重复出现）
    blocks = []
    for t in ts:
        if not blocks or blocks[-1] != t["category"]:
            blocks.append(t["category"])
    assert blocks == CATS, blocks
    # 第 9/10/11 轮：automation 20 个，子类自动分类（group 细分 5 类：pipeline(含 triage) / files / lab / rpa / report）
    auto_groups = {t["group"] for t in by["automation"]}
    assert auto_groups == {"14_automation_pipeline", "14_automation_files", "14_automation_lab", "14_automation_rpa",
                           "14_automation_report", "14_automation_watch", "14_automation_study", "14_automation_ops"}, sorted(auto_groups)
    # 第 25 轮：automation 定时巡检子类 7 个（id 前缀 auto_）
    watch_ids = [t["id"] for t in by["automation"] if t["group"] == "14_automation_watch"]
    assert watch_ids == ["auto_watch_url", "auto_watch_config", "auto_watch_due", "auto_watch_run", "auto_watch_loop", "auto_watch_report", "auto_lab_patrol", "auto_watch_alert", "auto_watch_diff", "auto_watch_notify", "auto_watch_compare", "auto_watch_snapshot", "auto_watch_trend", "auto_watch_task"], watch_ids
    # 第 11/12 轮：web/reverse 老方向补了 5+5 再 5+5（id 带 web_ / rev_ 前缀）
    assert len([t for t in by["web"] if t["id"].startswith("web_")]) == 10, [t["id"] for t in by["web"] if t["id"].startswith("web_")]
    # rev_ 里还有一个老工具 rev_report_html，r11/r12 的 10 个都在 reverse/18_extra/ 目录下
    assert len([t for t in by["reverse"] if t["id"].startswith("rev_") and t["entry"].startswith("reverse/18_extra/")]) == 10
    # 第 18 轮：web / reverse 也切 4 区块子类（web 4×12；reverse 13/12/12/12），按区块顺序连续成块
    old_spec = {"web": [("40_web_sqli", 12), ("41_web_inject", 12), ("42_web_recon", 12), ("43_web_tools", 12)],
                "reverse": [("50_rev_ident", 13), ("51_rev_static", 12), ("52_rev_unpack", 12), ("53_rev_tools", 12)]}
    for c, spec in old_spec.items():
        groups = [t["group"] for t in by[c]]
        blocks = [g for i, g in enumerate(groups) if i == 0 or groups[i - 1] != g]
        assert blocks == [g for g, _ in spec], (c, blocks)
        for g, n in spec:
            assert groups.count(g) == n, (c, g, groups.count(g))
    # 第 8 轮：四方向各 10 个、automation 20 个、全部 ready
    for c in ("crypto", "misc", "pwn", "ai_security", "automation") + tuple(NEW_DIRS_R14):
        assert all(t["status"] == "ready" for t in by[c]), [(t["id"], t["status"]) for t in by[c]]
    assert all(t["status"] == "ready" for t in ts), [(t["id"], t["status"]) for t in ts if t["status"] != "ready"]


def test_t3_required_fields_nonempty():
    m = load()
    str_fields = ["id", "category", "kit", "group", "name", "desc", "when", "need",
                  "got", "status", "source", "author", "license", "changes", "risk"]
    for t in tools(m):
        for k in str_fields:
            v = t.get(k)
            assert isinstance(v, str) and v.strip(), "%s.%s 为空: %r" % (t.get("id"), k, v)
        assert isinstance(t.get("network"), bool), t["id"]
        assert isinstance(t.get("writes_files"), bool), t["id"]
        assert isinstance(t.get("args"), list), t["id"]
        # 第 19 轮：select 参数不变量 —— 下拉菜单要能列出选项：options 非空、value 不重复、label 非空
        for a in t["args"]:
            if a.get("type") == "select":
                opts = a.get("options") or []
                assert opts, (t["id"], a.get("key"))
                assert all(isinstance(o.get("label"), str) and o["label"].strip() for o in opts), (t["id"], a.get("key"))
                assert len({o["value"] for o in opts}) == len(opts), (t["id"], a.get("key"))
        assert isinstance(t.get("deps"), list) and t["deps"], t["id"]
        assert t["status"] in ("ready", "planned", "missing"), (t["id"], t["status"])
        assert t["risk"] in VALID_RISK, (t["id"], t["risk"])
        # 「需要注明」四件套
        for k in ("source", "author", "license", "changes"):
            assert t[k].strip(), (t["id"], k)


def test_t4_ready_entry_and_checksum():
    m = load()
    for t in tools(m):
        if t["status"] != "ready":
            continue
        assert t["entry"], t["id"]
        p = os.path.join(SCRIPTS, t["entry"].replace("/", os.sep))
        assert os.path.isfile(p), "文件不存在: %s (%s)" % (t["entry"], t["id"])
        assert t["checksum"] == sha256_of(p), "checksum 不匹配: %s" % t["id"]


def test_t5_planned_shape():
    m = load()
    planned = [t for t in tools(m) if t["status"] == "planned"]
    # T13 落地后 97 个全部 ready，不再有 planned 占位；若以后加新方向，下面的形状检查继续生效
    assert len(planned) == 0, [t["id"] for t in planned]
    for t in planned:
        assert t["entry"] is None
        assert t["checksum"] is None
        assert t["kit"] == "ctfkit"
        assert t["args"] == []


def test_t6_args_normalized():
    m = load()
    for t in tools(m):
        seen = set()
        for a in t["args"]:
            k = a["key"]
            assert k and k not in seen, "%s 的 arg key 重复/为空: %r" % (t["id"], k)
            seen.add(k)
            assert a["type"] in VALID_TYPES, (t["id"], k, a["type"])
            assert isinstance(a["label"], str) and a["label"].strip(), (t["id"], k)
            assert isinstance(a["required"], bool) and isinstance(a["advanced"], bool)
            if a["type"] == "select":
                assert a.get("options"), "%s.%s 是 select 但没有 options" % (t["id"], k)


def test_t7_risk_network_writes():
    m = load()
    for t in tools(m):
        if t["status"] == "planned":
            continue
        if t["category"] == "web":
            assert t["network"] is True, t["id"]
        if t["category"] == "reverse":
            assert t["network"] is False, t["id"]
        assert t["writes_files"] in (True, False)


def test_t8_all_scripts_registered():
    m = load()
    entries = {t["entry"] for t in tools(m) if t.get("entry")}
    missing = []
    for d in ("web", "reverse", "crypto", "misc", "pwn", "ai_security", "automation") + tuple(NEW_DIRS_R14) + tuple(NEW_DIRS_R21):
        base = os.path.join(SCRIPTS, d)
        for dp, _, fns in os.walk(base):
            for fn in fns:
                if not fn.endswith(".py"):
                    continue
                rel = os.path.relpath(os.path.join(dp, fn), SCRIPTS).replace(os.sep, "/")
                # 公共模块/测试/lab 不需要登记成工具
                if "/tests/" in "/" + rel or fn.startswith("_") or fn in ("sqli_common.py", "vuln_common.py", "vuln_lab.py"):
                    continue
                if rel not in entries:
                    missing.append(rel)
    assert not missing, "以下脚本没登记进 manifest: %r" % missing


def test_t9_spot_check():
    m = load()
    by = {t["id"]: t for t in tools(m)}
    fh = by["flag_hunt"]
    assert fh["category"] == "web" and fh["entry"] == "web/11_ctf/flag_hunt.py"
    assert fh["network"] is True and fh["status"] == "ready"
    assert any(a["key"] == "url" and a["required"] for a in fh["args"])
    ms = by["magic_sniff"]
    assert ms["category"] == "reverse" and ms["entry"] == "reverse/01_filesig/magic_sniff.py"
    assert ms["network"] is False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e))
            print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
            if a.verbose:
                import traceback
                traceback.print_exc()
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())