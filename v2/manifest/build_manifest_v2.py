#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 manifest v2：读取 1.x scripts/manifest.json（331 工具，保持 args 原样），
为 SQLi 13 个工具补齐机器可读契约（consumes / produces / next / branches / scan），
并声明插件包（核心 + 7 大默认方向 + 按需方向包 + 离线全量扩展包，统一走 GitHub Releases 附件）。

用法：python3 v2/manifest/build_manifest_v2.py
输出：v2/manifest/manifest.v2.json
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SRC = os.path.join(REPO, "scripts", "manifest.json")
OUT = os.path.join(HERE, "manifest.v2.json")
VERSION = "2.0.0-beta1"


def consume(key, arg, label, required=False, default=None):
    return {"key": key, "arg": arg, "label": label, "required": required, "default": default}


def produce(key, frm, label, transform=None, when=None):
    d = {"key": key, "from": frm, "label": label}
    if transform:
        d["transform"] = transform
    if when:
        d["when"] = when
    return d


def opt(oid, label, detail, tool, overrides=None, note=None):
    return {
        "id": oid,
        "label": label,
        "detail": detail,
        "action": {"tool": tool, "overrides": overrides or {}, "note": note},
    }


# 公共 binds：URL/参数/引号/注释/原始值都来自事实黑板
def base_consumes(extra=None):
    cs = [
        consume("target.url", "url", "目标 URL", required=True),
        consume("target.param", "param", "注入参数名"),
        consume("target.quote", "quote", "闭合引号", default="'"),
        consume("target.comment", "comment", "注释符", default="-- -"),
    ]
    return cs + (extra or [])


BRANCHES = {
    "orderby_failed": [
        opt("retry-orderby-numeric", "数字型重试（quote 置空）", "数字型注入点清空闭合引号再跑 orderby_probe", "orderby_probe", {"quote": ""}),
        opt("union-scan", "UNION 自动扫列", "跳过 orderby，union_probe --union-scan 从 1 列试到 20 列", "union_probe", {"union-scan": "true", "max": "20"}),
        opt("bool-compare", "改用布尔盲注判据", "无回显时用 bool_compare 找 OK/FAIL 判据", "bool_compare"),
    ],
    "union_probe_failed": [
        opt("err-payload", "报错注入探测", "err_payload 试 extractvalue/updatexml 等报错回显", "err_payload"),
        opt("bool-compare", "布尔盲注判据", "bool_compare 找页面真假状态", "bool_compare"),
        opt("time-calibrate", "时间盲注校准", "time_calibrate 校准 sleep 延迟基线", "time_calibrate"),
    ],
    "tables_failed": [
        opt("err-payload", "报错注入探测", "err_payload 试报错回显", "err_payload"),
        opt("bool-compare", "布尔盲注判据", "bool_compare 找真假判据", "bool_compare"),
        opt("time-calibrate", "时间盲注校准", "time_calibrate 校准延迟", "time_calibrate"),
    ],
    "no_flag": [
        opt("err-extract-flag", "报错注入取 flag", "err_extract --what flag", "err_extract", {"what": "flag"}),
        opt("bool-engine-flag", "布尔盲注取 flag", "bool_engine 子查询问 flag", "bool_engine", {"sql": "(SELECT flag FROM users LIMIT 1)", "true": "OK", "false": "FAIL"}),
        opt("flag-hunt", "flag_hunt 全量扫", "v1 flag_hunt 再扫常见表/列", "flag_hunt", {"max-cols": "20"}),
    ],
}

CONTRACTS = {
    "orderby_probe": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([
            consume("target.base", "base", "参数原始值"),
        ]),
        "produces": [
            produce("sqli.columns", "columns", "页面列数", transform="int"),
            produce("sqli.first_bad", "first_bad", "第一个报错的 ORDER BY 序号", transform="int"),
        ],
        "next": ["union_probe"],
        "branches": [{"id": "orderby_failed", "title": "列数探测失败", "options": BRANCHES["orderby_failed"]}],
    },
    "union_probe": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([
            consume("sqli.columns", "cols", "列数（来自 orderby_probe）"),
            consume("target.base", "base", "参数原始值"),
        ]),
        "produces": [
            produce("sqli.columns", "columns", "页面列数", transform="int"),
            produce("sqli.echo_col", "visible[0]", "首个回显列（后续取数据出口）"),
            produce("sqli.visible_cols", "visible", "全部回显列", transform="join"),
        ],
        "next": ["union_extract"],
        "branches": [{"id": "union_probe_failed", "title": "UNION 回显探测失败", "options": BRANCHES["union_probe_failed"]}],
    },
    "union_extract": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([
            consume("sqli.columns", "cols", "列数"),
            consume("sqli.echo_col", "pos", "回显列出口"),
            consume("target.base", "base", "参数原始值"),
        ]),
        "produces": [
            produce("sqli.tables", "value", "库中的表名（逗号分隔）", when={"what": "tables"}),
            produce("sqli.table_columns", "value", "指定表的列名（逗号分隔）", when={"what": "columns"}),
            produce("sqli.value", "value", "抽到的数据值", when={"what": "data"}),
        ],
        "next": ["union_extract", "err_extract", "bool_engine", "time_engine", "flag_hunt"],
        "branches": [{"id": "tables_failed", "title": "库表枚举失败", "options": BRANCHES["tables_failed"]}],
    },
    "err_payload": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([consume("target.base", "base", "参数原始值")]),
        "produces": [
            produce("sqli.err_func", "hits[0].tag", "可用的报错函数"),
            produce("sqli.err_value", "hits[0].value", "报错首次取到的值"),
        ],
        "next": ["err_extract"],
        "branches": [{"id": "err_probe_done", "title": "报错探测完成", "options": BRANCHES["no_flag"]}],
    },
    "err_extract": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([
            consume("sqli.err_func", "func", "报错函数（err_payload 探测结果）", default="auto"),
            consume("target.base", "base", "参数原始值"),
        ]),
        "produces": [
            produce("sqli.err_value", "value", "报错注入取到的值"),
        ],
        "next": ["err_extract", "flag_hunt"],
        "branches": [{"id": "err_extract_failed", "title": "报错注入取数失败", "options": BRANCHES["no_flag"]}],
    },
    "bool_compare": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([consume("target.base", "base", "参数原始值")]),
        "produces": [
            produce("sqli.bool_true", "candidates[0].true", "最稳判据的真值写法"),
            produce("sqli.bool_false", "candidates[0].false", "最稳判据的假值写法"),
            produce("sqli.bool_payload", "candidates[0].name", "最稳判据名称"),
        ],
        "next": ["bool_engine"],
        "branches": [{"id": "bool_compare_done", "title": "布尔判据探测完成", "options": BRANCHES["union_probe_failed"]}],
    },
    "bool_engine": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([
            consume("sqli.bool_true", "true", "真值写法"),
            consume("sqli.bool_false", "false", "假值写法"),
            consume("target.base", "base", "参数原始值"),
        ]),
        "produces": [
            produce("sqli.bool_value", "value", "布尔盲注取到的值"),
        ],
        "next": ["flag_hunt"],
        "branches": [{"id": "bool_engine_failed", "title": "布尔盲注失败", "options": BRANCHES["no_flag"]}],
    },
    "time_calibrate": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([consume("target.base", "base", "参数原始值")]),
        "produces": [
            produce("sqli.time_threshold", "suggest_threshold", "建议延迟阈值（秒）"),
            produce("sqli.time_sleep", "workable[0].name", "可用的 sleep 写法"),
        ],
        "next": ["time_engine"],
        "branches": [{"id": "time_calibrate_done", "title": "时间盲注校准完成", "options": BRANCHES["no_flag"]}],
    },
    "time_engine": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([
            consume("sqli.time_threshold", "threshold", "延迟阈值（来自 time_calibrate）"),
            consume("sqli.time_sleep", "sleep-text", "sleep 写法"),
            consume("target.base", "base", "参数原始值"),
        ]),
        "produces": [
            produce("sqli.time_value", "value", "时间盲注取到的值"),
        ],
        "next": ["flag_hunt"],
        "branches": [{"id": "time_engine_failed", "title": "时间盲注失败", "options": BRANCHES["no_flag"]}],
    },
    "schema_dump": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([
            consume("sqli.columns", "cols", "列数"),
            consume("sqli.echo_col", "pos", "回显列出口"),
        ]),
        "produces": [
            produce("sqli.schema", "tables", "库结构 JSON"),
        ],
        "next": ["data_export"],
        "branches": [],
    },
    "data_export": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([
            consume("sqli.columns", "cols", "列数"),
            consume("sqli.echo_col", "pos", "回显列出口"),
        ]),
        "produces": [
            produce("sqli.export_table", "table", "导出的表名"),
            produce("sqli.export_rows", "rows", "导出的数据行"),
        ],
        "next": [],
        "branches": [],
    },
    "hash_hint": {
        "direction": "web",
        "scan": False,
        "consumes": [
            consume("sqli.hash", "hash", "待识别的散列"),
        ],
        "produces": [
            produce("sqli.hash_type", "items[0].type", "散列类型"),
        ],
        "next": [],
        "branches": [],
    },
    "flag_hunt": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([
            consume("target.base", "base", "参数原始值"),
            consume("sqli.columns", "max-cols", "最大尝试列数", default="20"),
        ]),
        "produces": [
            produce("sqli.flag_hunt_tables", "tables", "扫过的表", transform="join"),
            produce("sqli.flag_hunt_values", "found", "扫到的候选值"),
        ],
        "next": [],
        "branches": [],
    },
}

PACKAGES = [
    {
        "id": "core", "name": "核心引擎", "desc": "Rust core：工作区/事实黑板/manifest v2/调度/白名单 + Python sidecar",
        "tier": "core", "directions": [], "default_enabled": True,
        "asset": "ctfkit-2.0.0-beta1-core.zip", "size_hint": "随安装包内置",
    },
    {"id": "web", "name": "Web 方向包", "desc": "SQLi/XSS/命令注入/文件上传等 Web 工具", "tier": "default",
     "directions": ["web"], "default_enabled": True, "asset": "ctfkit-2.0.0-beta1-pack-web.zip", "size_hint": "~8MB"},
    {"id": "pwn", "name": "Pwn 方向包", "desc": "栈/堆/格式化串/ROP + 内核 QEMU 编排", "tier": "default",
     "directions": ["pwn"], "default_enabled": True, "asset": "ctfkit-2.0.0-beta1-pack-pwn.zip", "size_hint": "~6MB"},
    {"id": "crypto", "name": "Crypto 方向包", "desc": "RSA/AES/格/哈希与编码", "tier": "default",
     "directions": ["crypto"], "default_enabled": True, "asset": "ctfkit-2.0.0-beta1-pack-crypto.zip", "size_hint": "~5MB"},
    {"id": "reverse", "name": "Reverse 方向包", "desc": "Ghidra headless 编排 + 多载体 triage（Wasm/Flutter/Godot/Android）", "tier": "default",
     "directions": ["reverse"], "default_enabled": True, "asset": "ctfkit-2.0.0-beta1-pack-reverse.zip", "size_hint": "~7MB"},
    {"id": "misc", "name": "Misc 方向包", "desc": "隐写/编码/压缩包/杂项", "tier": "default",
     "directions": ["misc"], "default_enabled": True, "asset": "ctfkit-2.0.0-beta1-pack-misc.zip", "size_hint": "~6MB"},
    {"id": "traffic", "name": "Traffic 方向包", "desc": "流量分析/协议解析/pcap", "tier": "default",
     "directions": ["traffic"], "default_enabled": True, "asset": "ctfkit-2.0.0-beta1-pack-traffic.zip", "size_hint": "~5MB"},
    {"id": "ai-security", "name": "AI Security 方向包", "desc": "攻防双模式：防御自查 + 攻击端工作台（提示注入/文档投毒/Tokenizer/模型文件/MCP 审计）", "tier": "default",
     "directions": ["ai-security"], "default_enabled": True, "asset": "ctfkit-2.0.0-beta1-pack-ai-security.zip", "size_hint": "~5MB"},
    {"id": "academy", "name": "学院/靶场包", "desc": "VulnLab 本地靶场 + 新手学院课程（按需下载）", "tier": "ondemand",
     "directions": ["academy", "lab"], "default_enabled": False, "asset": "ctfkit-2.0.0-beta1-pack-academy.zip", "size_hint": "~12MB"},
    {"id": "cloud", "name": "云原生方向包", "desc": "k8s/容器/云元数据（按需下载）", "tier": "ondemand",
     "directions": ["cloud"], "default_enabled": False, "asset": "ctfkit-2.0.0-beta1-pack-cloud.zip", "size_hint": "~4MB"},
    {"id": "chain", "name": "区块链方向包", "desc": "EVM/Solana 合约与交易（按需下载）", "tier": "ondemand",
     "directions": ["chain"], "default_enabled": False, "asset": "ctfkit-2.0.0-beta1-pack-chain.zip", "size_hint": "~4MB"},
    {"id": "mobile", "name": "移动端方向包", "desc": "Android/鸿蒙逆向（按需下载）", "tier": "ondemand",
     "directions": ["mobile"], "default_enabled": False, "asset": "ctfkit-2.0.0-beta1-pack-mobile.zip", "size_hint": "~4MB"},
    {"id": "ops", "name": "运维方向包", "desc": "WSL/Docker/SSH 探测与运维辅助（按需下载）", "tier": "ondemand",
     "directions": ["ops"], "default_enabled": False, "asset": "ctfkit-2.0.0-beta1-pack-ops.zip", "size_hint": "~3MB"},
    {"id": "full-offline", "name": "离线全量扩展包", "desc": "全部方向 + 按需包 + 真题回归集，离线环境一次装齐", "tier": "ondemand",
     "directions": ["*"], "default_enabled": False, "asset": "ctfkit-2.0.0-beta1-offline-full.zip", "size_hint": "~90MB"},
]


def main():
    m = json.load(open(SRC, encoding="utf-8"))
    tools = m["tools"]
    by_id = {t["id"]: t for t in tools}
    missing = [tid for tid in CONTRACTS if tid not in by_id]
    if missing:
        print("[!] 契约引用了不存在的工具:", missing)
        sys.exit(1)

    for t in tools:
        entry = os.path.join(REPO, "scripts", t["entry"])
        if not os.path.exists(entry):
            print("[!] 工具脚本不存在:", t["id"], t["entry"])
            sys.exit(1)
        # 所有带 json 开关的工具在 v2 中默认开启 --json（runner 解析事实依赖它）
        for a in t.get("args", []):
            # 规范化 1.x manifest 里的 null 字段，方便 v2 强类型反序列化
            a["options"] = a.get("options") or []
            a["allowCustom"] = bool(a.get("allowCustom"))
            a["required"] = bool(a.get("required"))
            a["positional"] = bool(a.get("positional"))
            a["advanced"] = bool(a.get("advanced"))
            a["label"] = a.get("label") or a.get("key")
            a["type"] = a.get("type") or "text"
            if a.get("key") == "json" and a.get("type") == "check":
                a["default"] = True
        c = CONTRACTS.get(t["id"], {
            "direction": t.get("direction") or None,
            "scan": False,
            "consumes": [],
            "produces": [],
            "next": [],
            "branches": [],
        })
        t["contract"] = c

    # 校验 13 个 SQLi 工具契约完整
    for tid in CONTRACTS:
        c = by_id[tid]["contract"]
        assert c["consumes"], f"{tid} 缺 consumes"
        assert isinstance(c["produces"], list), f"{tid} 缺 produces"
        assert isinstance(c["next"], list), f"{tid} 缺 next"

    out = {
        "schema": 2,
        "app": {"name": m["app"]["name"], "version": VERSION, "binary": m["app"].get("binary", "ctfkit")},
        "directions": m.get("directions", []),
        "packages": [
            {
                **p,
                "url_template": "https://github.com/axiuci25-lang/ctfkit/releases/download/v{version}/{asset}",
                "sha256": None,
            }
            for p in PACKAGES
        ],
        "tools": tools,
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print(f"[+] 写出 {OUT}：{len(tools)} 工具，{len(CONTRACTS)} 个 SQLi 契约，{len(PACKAGES)} 个插件包")


if __name__ == "__main__":
    main()