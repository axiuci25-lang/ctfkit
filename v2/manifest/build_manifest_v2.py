#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 manifest v2：读取 1.x scripts/manifest.json（331 工具，保持 args 原样），
为 SQLi 13 个工具补齐机器可读契约（consumes / produces / next / branches / scan），
并声明插件包（核心 + 7 大默认方向 + 按需方向包 + 离线全量扩展包，统一走 GitHub Releases 附件）。

用法：python3 v2/manifest/build_manifest_v2.py
输出：v2/manifest/manifest.v2.json
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SRC = os.path.join(REPO, "scripts", "manifest.json")
OUT = os.path.join(HERE, "manifest.v2.json")
SHA_FILE = os.path.join(HERE, "package_sha256.json")
VERSION = "2.1.0-rc2"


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
            # 注意：不直接消费 sqli.err_func —— err_payload 产出的 tag 是 `mysql-extractvalue` 这类
            # 带前缀标识，脚本 --func 只认 extractvalue/updatexml/exp/geometrycollection/auto；
            # solver 会归一化后显式传 --func，步骤卡直接执行时用默认 auto 兜底。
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
            produce("target.quote", "quote", "判据使用的闭合引号（数字型可为空）"),
        ],
        "next": ["bool_engine"],
        "branches": [{"id": "bool_compare_done", "title": "布尔判据探测完成", "options": BRANCHES["union_probe_failed"]}],
    },
    "bool_engine": {
        "direction": "web",
        "scan": True,
        "consumes": base_consumes([
            consume("target.base", "base", "参数原始值"),
            consume("web.bool_max", "max", "最大取回长度", default="120"),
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
            produce("sqli.time_sleep", "workable[0].payload", "可用的 sleep 写法（如 sleep(1.0)）"),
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
            consume("web.time_max", "max", "最大取回长度", default="120"),
            consume("web.time_workers", "workers", "并发提取的位置数（默认 3，1=串行）", default="3"),
        ]),
        "produces": [
            produce("sqli.time_value", "value", "时间盲注取到的值"),
        ],
        "next": ["flag_hunt"],
        "timeout_s": 900,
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


# ============================================================
# beta2：Web 全链补齐（SSTI / 命令注入 / LFI / SSRF / XXE / 上传 / 无字母数字 RCE）
# 新脚本放在 v2/tools/web（1.x scripts/ 只做必要 bugfix，不新增 1.x 工具定义）
# ============================================================

def targ(key, label, typ="text", required=False, default=None, options=None,
         allow_custom=False, advanced=False, placeholder=None):
    return {
        "key": key, "label": label, "type": typ, "required": required,
        "default": default, "placeholder": placeholder, "advanced": advanced,
        "options": options or [], "allowCustom": allow_custom, "positional": False,
    }


def common_web_args(extra):
    args = [
        targ("url", "目标 URL", required=True, placeholder="http://127.0.0.1:8899/vuln/..."),
        targ("param", "参数名（可空自动取 URL 第一个）", placeholder="id / name / code / file"),
    ]
    args += extra
    args += [
        targ("cookie", "Cookie", advanced=True),
        targ("header", "额外请求头 K:V", advanced=True),
        targ("timeout", "超时(秒)", typ="number", default="15", advanced=True),
        targ("json", "结果 JSON 文件（Runner 自动注入）", advanced=True),
        targ("quiet", "少打印", typ="check", advanced=True),
    ]
    return args


METHOD_ARG = targ("method", "请求方法", typ="select", default="GET", allow_custom=True,
                  options=[{"value": "GET", "label": "GET（默认）"}, {"value": "POST", "label": "POST"}])
OS_ARG = targ("os", "目标系统", typ="select", default="auto", allow_custom=True,
              options=[{"value": "auto", "label": "auto"}, {"value": "linux", "label": "linux"}, {"value": "windows", "label": "windows"}])

EXTRA_TOOLS = [
    {
        "id": "xss_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "XSS 利用取 flag", "desc": "投递 document.cookie 相关 XSS 载荷（可自定义），从反射响应中抓 flag。",
        "entry": "v2/tools/web/13_xss/xss_exploit.py", "status": "ready",
        "args": common_web_args([
            targ("payload", "自定义 payload（非空只试它）", placeholder="<script>document.cookie</script>"),
            METHOD_ARG,
            targ("data", "POST 数据", advanced=True),
        ]),
    },
    {
        "id": "ssti_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "SSTI 利用取 flag", "desc": "按扫描命中的模板语法投递 {{flag}}/引擎读数/命令执行载荷，抓 flag。",
        "entry": "v2/tools/web/17_ssti/ssti_exploit.py", "status": "ready",
        "args": common_web_args([
            targ("payload", "自定义 payload（非空只试它）", placeholder="{{flag}}"),
            targ("syntax", "扫描命中的模板语法（如 {{7*7}}）", advanced=True),
            METHOD_ARG,
            targ("data", "POST 数据", advanced=True),
        ]),
    },
    {
        "id": "cmd_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "命令注入利用取 flag", "desc": "在参数值后拼接 8 种分隔符执行 --cmd（默认 cat /flag），抓回显 flag。",
        "entry": "v2/tools/web/14_cmd/cmd_exploit.py", "status": "ready",
        "args": common_web_args([targ("cmd", "执行命令", default="cat /flag"), METHOD_ARG, targ("data", "POST 数据", advanced=True)]),
    },
    {
        "id": "lfi_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "LFI/路径穿越利用取 flag", "desc": "用 ../ 多层变体/绝对路径/php://filter 读取 --file（默认 /flag），抓 flag。",
        "entry": "v2/tools/web/15_file/lfi_exploit.py", "status": "ready",
        "args": common_web_args([targ("file", "要读的文件", default="/flag"), OS_ARG, METHOD_ARG, targ("data", "POST 数据", advanced=True)]),
    },
    {
        "id": "ssrf_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "SSRF 利用取 flag", "desc": "让服务器访问云元数据/user-data/IAM 等目标，抓回显 flag。",
        "entry": "v2/tools/web/16_ssrf/ssrf_exploit.py", "status": "ready",
        "args": common_web_args([targ("target", "服务端请求目标", default="169.254.169.254/latest/user-data"), METHOD_ARG, targ("data", "POST 数据", advanced=True)]),
    },
    {
        "id": "xxe_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "XXE 利用取 flag", "desc": "POST 带外部实体的 XML 读取 --file（默认 /flag），抓回显 flag。",
        "entry": "v2/tools/web/18_xxe/xxe_exploit.py", "status": "ready",
        "args": common_web_args([targ("file", "要读的文件", default="/flag")]),
    },
    {
        "id": "upload_scan", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "任意文件上传扫描", "desc": "上传带唯一标记的 .php 探针，访问返回链接确认能否落地执行。",
        "entry": "v2/tools/web/22_upload/upload_scan.py", "status": "ready",
        "args": common_web_args([targ("filename", "上传文件名", default="probe.php")]),
    },
    {
        "id": "upload_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "文件上传利用取 flag", "desc": "上传 PHP webshell（默认 shell.php）并带 ?cmd=cat /flag 触发，抓 flag。",
        "entry": "v2/tools/web/22_upload/upload_exploit.py", "status": "ready",
        "args": common_web_args([targ("filename", "webshell 文件名", default="shell.php"), targ("cmd", "执行命令", default="cat /flag")]),
    },
    {
        "id": "noalnum_scan", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "无字母数字 RCE 扫描", "desc": "对比普通 payload 被 WAF 拦截与 ~(按位取反) 编码 payload 是否可执行。",
        "entry": "v2/tools/web/23_noalnum/noalnum_scan.py", "status": "ready",
        "args": common_web_args([]),
    },
    {
        "id": "noalnum_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "无字母数字 RCE 利用取 flag", "desc": "生成不含字母数字的 PHP ~ 编码 payload 执行命令/读 /flag，抓 flag。",
        "entry": "v2/tools/web/23_noalnum/noalnum_exploit.py", "status": "ready",
        "args": common_web_args([targ("cmd", "执行命令", default="cat /flag")]),
    },
    {
        "id": "nosql_scan", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "NoSQL 注入扫描", "desc": "尝试 $regex/$ne/$gt/$exists 等 NoSQL 操作符（查询串或 JSON 体），从登录响应中识别绕过或 flag。",
        "entry": "v2/tools/web/09_nosql/nosql_scan.py", "status": "ready",
        "args": common_web_args([
            METHOD_ARG,
            targ("data", "POST JSON/表单数据", advanced=True),
            targ("field", "JSON 注入字段（默认同 param）", advanced=True),
            targ("payload", "自定义操作符值", advanced=True),
        ]),
    },
    {
        "id": "nosql_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "NoSQL 注入利用取 flag", "desc": "自动尝试 $regex/$ne/$gt 等操作符载荷（可自定义 payload），命中 flag 即停并导出复现步骤。",
        "entry": "v2/tools/web/09_nosql/nosql_exploit.py", "status": "ready",
        "args": common_web_args([
            METHOD_ARG,
            targ("data", "POST JSON 基础数据", advanced=True),
            targ("field", "JSON 注入字段（默认同 param）", advanced=True),
            targ("payload", "自定义操作符值（非空只试它）", placeholder='{"$regex":".*"}'),
        ]),
    },
    {
        "id": "crlf_scan", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "CRLF 响应头注入扫描", "desc": "投递 %0d%0a / 双重编码换行载荷，检查 302/200 响应头与正文中的注入标记或 flag。",
        "entry": "v2/tools/web/19_hdr/crlf_scan.py", "status": "ready",
        "args": common_web_args([
            METHOD_ARG,
            targ("data", "POST 表单数据", advanced=True),
            targ("payload", "自定义 CRLF payload", advanced=True),
            targ("all-params", "扫描全部参数", typ="check", advanced=True),
        ]),
    },
    {
        "id": "crlf_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "CRLF 响应头注入利用取 flag", "desc": "投递带 X-Boss/X-Injected 的换行载荷（不跟随 3xx），从响应头或响应体抓 flag。",
        "entry": "v2/tools/web/19_hdr/crlf_exploit.py", "status": "ready",
        "args": common_web_args([
            METHOD_ARG,
            targ("data", "POST 表单数据", advanced=True),
            targ("payload", "自定义 CRLF payload（非空只试它）", placeholder="%0d%0aX-Boss: 1%0d%0aX-Injected: W7XK"),
        ]),
    },
    {
        "id": "hdr_scan", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "HDR（LDAP/XPath）注入扫描", "desc": "尝试 LDAP 通配/闭合与 XPath 永真载荷，从登录响应中识别绕过、报错或 flag。",
        "entry": "v2/tools/web/19_hdr/hdr_scan.py", "status": "ready",
        "args": common_web_args([
            METHOD_ARG,
            targ("kind", "注入类型", typ="select", default="auto", allow_custom=True,
                 options=[{"value": "auto", "label": "auto（先 LDAP 后 XPath）"},
                          {"value": "ldap", "label": "ldap"}, {"value": "xpath", "label": "xpath"}]),
            targ("data", "POST 表单数据", advanced=True),
            targ("payload", "自定义 payload", advanced=True),
            targ("all-params", "扫描全部参数", typ="check", advanced=True),
        ]),
    },
    {
        "id": "hdr_exploit", "category": "web", "kit": "web-chain-kit", "group": "44_web_chain",
        "name": "HDR（LDAP/XPath）注入利用取 flag", "desc": "按 URL 特征自动选择 LDAP 或 XPath 绕过载荷（可自定义 kind/payload），命中 flag 即停。",
        "entry": "v2/tools/web/19_hdr/hdr_exploit.py", "status": "ready",
        "args": common_web_args([
            METHOD_ARG,
            targ("kind", "注入类型", typ="select", default="auto", allow_custom=True,
                 options=[{"value": "auto", "label": "auto"},
                          {"value": "ldap", "label": "ldap"}, {"value": "xpath", "label": "xpath"}]),
            targ("data", "POST 表单数据", advanced=True),
            targ("payload", "自定义 payload（非空只试它）", placeholder="' or '1'='1"),
        ]),
    },
]

WEB_SCAN_TOOLS = {
    "xss_scan": ("xss_exploit", {"rows": True}),
    "ssti_scan": ("ssti_exploit", {"rows": True}),
    "cmd_inject": ("cmd_exploit", {"rows": True}),
    "traversal_scan": ("lfi_exploit", {"rows": True}),
    "ssrf_scan": ("ssrf_exploit", {"rows": True}),
    "xxe_scan": ("xxe_exploit", {"rows": True}),
    "upload_scan": ("upload_exploit", {"rows": False}),
    "noalnum_scan": ("noalnum_exploit", {"rows": False}),
    "nosql_scan": ("nosql_exploit", {"rows": True}),
    "crlf_scan": ("crlf_exploit", {"rows": True}),
    "hdr_scan": ("hdr_exploit", {"rows": True}),
}
WEB_EXPLOIT_TOOLS = {
    "xss_exploit": {"alt": {"payload": "<img src=x onerror=document.cookie>"}},
    "ssti_exploit": {"extra_consumes": [consume("web.scan_payload", "syntax", "扫描命中的模板语法")]},
    "cmd_exploit": {"alt": {"cmd": "cat /flag"}},
    "lfi_exploit": {"alt": {"file": "/flag"}},
    "ssrf_exploit": {"alt": {"target": "169.254.169.254/latest/meta-data/iam/security-credentials/"}},
    "xxe_exploit": {"alt": {"file": "/flag"}},
    "upload_exploit": {"alt": {"filename": "shell2.php", "cmd": "cat /flag"}, "extra_produces": [
        produce("web.uploaded_url", "uploaded_url", "上传后的访问地址"),
    ]},
    "noalnum_exploit": {"alt": {"cmd": "cat /flag"}},
    "nosql_exploit": {"alt": {"payload": '{"$regex":".*"}'}},
    "crlf_exploit": {"alt": {"payload": "%250d%250aX-Boss: 1%0d%0aX-Injected: W7XK"}},
    "hdr_exploit": {"alt": {"kind": "xpath", "payload": "' or '1'='1"}},
}

WEB_BRANCH_FOR_SCAN = [
    opt("force-exploit", "直接利用（默认载荷）", "扫描未命中时仍投递利用载荷（可能是 WAF 漏报）", "EXPLOIT"),
    opt("rescan-all", "全参数重扫", "开启 --all-params 把所有参数都扫一遍", "SCAN"),
]
WEB_BRANCH_FOR_EXPLOIT = [
    opt("retry-exploit", "重试默认利用载荷", "用默认参数再投一次利用载荷", "EXPLOIT"),
    opt("alt-payload", "换一套备用载荷/参数", "换备用文件/命令/文件名/元数据目标再试", "EXPLOIT"),
]


def web_scan_contract(exploit_tool, rows):
    if rows:
        produces = [
            produce("web.param", "rows[0].param", "命中的参数"),
            produce("web.scan_name", "rows[0].name", "命中的漏洞类型"),
            produce("web.scan_payload", "rows[0].payload", "扫描命中的探测载荷"),
            produce("web.scan_evidence", "rows[0].evidence", "扫描证据"),
        ]
    else:
        produces = [
            produce("web.param", "param", "命中的参数"),
            produce("web.payload", "payload", "探测载荷"),
            produce("web.evidence", "evidence", "探测证据"),
        ]
    branches = [{"id": "scan_no_hit", "title": "扫描未命中", "options": [
        opt("force-exploit", "直接利用（默认载荷）", "扫描未命中时仍投递利用载荷", exploit_tool),
        opt("rescan-all", "全参数重扫", "改用更宽参数/备用扫描重试", None),
    ]}]
    return {
        "direction": "web", "scan": True, "json_file_arg": "json",
        "consumes": [
            consume("target.url", "url", "目标 URL", required=True),
            consume("target.param", "param", "注入参数名"),
        ],
        "produces": produces,
        "next": [exploit_tool],
        "branches": branches,
    }


def web_exploit_contract(tid):
    spec = WEB_EXPLOIT_TOOLS.get(tid, {})
    produces = [
        produce("web.kind", "kind", "漏洞类型"),
        produce("web.payload", "payload", "最终载荷"),
        produce("web.evidence", "evidence", "利用证据"),
        produce("web.flag", "flag", "利用取到的 flag"),
        produce("web.final_url", "final_url", "复现请求 URL"),
    ] + spec.get("extra_produces", [])
    return {
        "direction": "web", "scan": True, "json_file_arg": "json",
        "consumes": [
            consume("target.url", "url", "目标 URL", required=True),
            consume("target.param", "param", "注入参数名"),
        ] + spec.get("extra_consumes", []),
        "produces": produces,
        "next": [],
        "branches": [{"id": "exploit_no_flag", "title": "利用未命中 flag", "options": WEB_BRANCH_FOR_EXPLOIT}],
    }


def file_contract(direction, file_key="file"):
    return {
        "direction": direction, "scan": False,
        "consumes": [consume("target.file", file_key, "目标文件（本地路径）", required=True)],
        "produces": [], "next": [], "branches": [],
    }


# Reverse / Pwn 编排：本地文件目标通过 target.file 事实注入各工具（file/target 参数）
REVERSE_FILE_TOOLS = [
    "secret_scan", "strings_scan", "magic_sniff", "entropy_map", "rev_compiler_id",
    "packer_id", "pe_parse", "elf_parse", "rev_pyc_info", "rev_wasm_info",
    "rev_java_class", "rev_dex_info", "rev_macho_info", "rev_apk_info",
    "archive_probe", "stego_check", "upx_helper",
]
PWN_FILE_TOOLS = ["pwn_elf_checksec", "pwn_elf_got_symbols", "pwn_rop_find", "pwn_got_plan"]
# Crypto / Misc / Traffic 编排：Crypto 以 unicode_escape 作为文件入口（其余算法工具由 stage 读文件后按文本参数调用）；
# Misc/Traffic 的文件型工具全部绑定 target.file -> --file。
CRYPTO_FILE_TOOLS = ["crypto_unicode_escape"]
MISC_FILE_TOOLS = [
    "misc_file_magic", "misc_zip_probe", "misc_pcap_prefilter", "misc_pdf_probe",
    "misc_bin_grep", "misc_png_chunk", "misc_jpg_exif", "misc_stego_bits",
    "misc_bmp_lsb", "misc_eof_scan", "misc_wav_lsb", "misc_morse_audio",
    "misc_gif_info", "misc_mp3_id3", "misc_mp4_atoms", "misc_strings_entropy",
    "misc_brainfuck", "misc_whitespace_stego",
]
TRAFFIC_FILE_TOOLS = [
    "traffic_pcap_summary", "traffic_pcap_split", "traffic_tcp_streams",
    "traffic_service_map", "traffic_conv_stats", "traffic_http_extract",
    "traffic_webshell_analyze", "traffic_http_pairs", "traffic_http_replay",
    "traffic_http_blob_list", "traffic_dns_extract", "traffic_icmp_extract",
    "traffic_ftp_extract", "traffic_tls_sni", "traffic_tls_cert",
    "traffic_file_restore", "traffic_arp_scan", "traffic_scan_detect",
    "traffic_beacon_detect", "traffic_secret_leak_scan",
]
for tid in REVERSE_FILE_TOOLS:
    CONTRACTS[tid] = file_contract("reverse")
for tid in PWN_FILE_TOOLS:
    CONTRACTS[tid] = file_contract("pwn")
for tid in CRYPTO_FILE_TOOLS:
    CONTRACTS[tid] = file_contract("crypto")
for tid in MISC_FILE_TOOLS:
    CONTRACTS[tid] = file_contract("misc")
for tid in TRAFFIC_FILE_TOOLS:
    CONTRACTS[tid] = file_contract("traffic")
CONTRACTS["pwn_pie_leak_plan"] = {
    "direction": "pwn", "scan": False,
    "consumes": [
        consume("pwn.pie_opt", "pie", "PIE 开关", default="on"),
        consume("pwn.libc_opt", "libc", "是否有 libc", default="on"),
        consume("pwn.relro_opt", "relro", "RELRO 级别", default="partial"),
        consume("pwn.canary_opt", "canary", "Canary 开关", default="off"),
        consume("pwn.leak_func", "leak-func", "泄露函数", default="puts"),
        consume("pwn.got_symbol", "got-symbol", "泄露符号"),
    ],
    "produces": [], "next": ["pwn_overflow_template"], "branches": [],
}
CONTRACTS["pwn_overflow_template"] = {
    "direction": "pwn", "scan": False,
    "consumes": [
        consume("pwn.tpl_style", "style", "模板类型（ret2text/ret2libc）", default="ret2libc"),
        consume("pwn.offset", "offset", "溢出偏移", default="40"),
        consume("pwn.host", "host", "远端 host", default="127.0.0.1"),
        consume("pwn.port", "port", "远端 port", default="9999"),
        consume("pwn.tpl_arch", "arch", "模板架构", default="amd64"),
    ],
    "produces": [], "next": [], "branches": [],
}
CONTRACTS["pwn_rop_planner"] = {
    "direction": "pwn", "scan": False,
    "consumes": [
        consume("pwn.rop_text", "text", "ROP gadget 文本"),
        consume("pwn.rop_mode", "mode", "调用模式", default="system"),
    ],
    "produces": [], "next": [], "branches": [],
}

for tid, (exploit_tool, meta) in WEB_SCAN_TOOLS.items():
    CONTRACTS[tid] = web_scan_contract(exploit_tool, meta["rows"])
for tid in WEB_EXPLOIT_TOOLS:
    CONTRACTS[tid] = web_exploit_contract(tid)

# 2.1.0-beta1：auto_scan（一键全类体检）作为自动识别阶段的前置候选发现器：
# runner 自动注入 --json 输出路径并读取 {"url","rows":[[name,level,why,count]...]}，
# Plan 引擎解析命中项后映射为候选链并加权（显式链不触发全类扫描）。
CONTRACTS["auto_scan"] = {
    "direction": "web", "scan": True, "json_file_arg": "json",
    "consumes": [
        consume("target.url", "url", "目标 URL", required=True),
        consume("target.param", "param", "注入参数名"),
    ],
    "produces": [],
    "next": [],
    "branches": [],
    "timeout_s": 90,
}


# ============================================================
# 2.1.0-beta3：Reverse 深度（多载体 triage + Ghidra headless）与 Pwn 堆工具
# ============================================================
def beta3_file_arg(label="目标文件（本地路径）"):
    return targ("file", label, typ="file", required=True)


BETA3_TOOLS = [
    {
        "id": "rev_deep_triage", "category": "reverse", "kit": "reverse-deep-kit", "group": "54_rev_deep",
        "name": "Reverse 深度分诊（多载体）",
        "desc": "一次静态识别 APK/Flutter/Unity/Godot/.NET/PyInstaller/ELF/PE/Mach-O/Wasm 等载体，输出主载体、置信度、证据与推荐工具链。",
        "entry": "v2/tools/reverse/19_deep/deep_triage.py", "status": "ready",
        "args": [beta3_file_arg(), targ("max-mb", "最多读取 MB", typ="number", default="64", advanced=True),
                 targ("json", "输出 JSON", typ="check")],
    },
    {
        "id": "rev_godot_pck", "category": "reverse", "kit": "reverse-deep-kit", "group": "54_rev_deep",
        "name": "Godot PCK 解析/提取",
        "desc": "解析 Godot 3/4 独立 .pck、PE/ELF 内嵌 GDPC、APK/ZIP 内 PCK 目录，扫描文本/flag，可安全释放小条目。",
        "entry": "v2/tools/reverse/19_deep/godot_pck.py", "status": "ready",
        "args": [beta3_file_arg("Godot PCK/内嵌 PCK 文件"), targ("max-mb", "最多读取 MB", typ="number", default="128", advanced=True),
                 targ("max-entry-kb", "单条目扫描/提取上限 KB", typ="number", default="512", advanced=True),
                 targ("extract", "释放小条目", typ="check"), targ("out", "释放目录", advanced=True),
                 targ("json", "输出 JSON", typ="check")],
    },
    {
        "id": "rev_unity_meta", "category": "reverse", "kit": "reverse-deep-kit", "group": "54_rev_deep",
        "name": "Unity IL2CPP metadata 解析",
        "desc": "解析原始 global-metadata.dat / APK 内 metadata，提取版本、字符串表、flag，并探测 Unity/libil2cpp 载体。",
        "entry": "v2/tools/reverse/19_deep/unity_meta.py", "status": "ready",
        "args": [beta3_file_arg("global-metadata.dat/APK/二进制"), targ("max-mb", "最多读取 MB", typ="number", default="128", advanced=True),
                 targ("max-strings", "最多返回字符串数（0=全部）", typ="number", default="200", advanced=True),
                 targ("json", "输出 JSON", typ="check")],
    },
    {
        "id": "rev_dotnet_meta", "category": "reverse", "kit": "reverse-deep-kit", "group": "54_rev_deep",
        "name": ".NET 元数据（BSJB）解析",
        "desc": "定位 BSJB 签名，解析流表、#Strings、#US（UTF-16LE 用户字符串）并提取 flag。",
        "entry": "v2/tools/reverse/19_deep/dotnet_meta.py", "status": "ready",
        "args": [beta3_file_arg(".NET exe/dll 或裸元数据"), targ("max-mb", "最多读取 MB", typ="number", default="64", advanced=True),
                 targ("max-strings", "最多返回字符串数（0=全部）", typ="number", default="200", advanced=True),
                 targ("json", "输出 JSON", typ="check")],
    },
    {
        "id": "rev_pyinstaller", "category": "reverse", "kit": "reverse-deep-kit", "group": "54_rev_deep",
        "name": "PyInstaller CArchive 扫描",
        "desc": "定位 MEI cookie，解析 TOC 条目（名字/类型/大小/偏移），支持 zlib 解压、脚本预览、flag 扫描与可选释放。",
        "entry": "v2/tools/reverse/19_deep/pyinstaller_scan.py", "status": "ready",
        "args": [beta3_file_arg("PyInstaller 打包的 exe/elf/bin"), targ("max-mb", "最多读取 MB", typ="number", default="128", advanced=True),
                 targ("max-entry-kb", "单条目解压/扫描上限 KB", typ="number", default="1024", advanced=True),
                 targ("extract", "释放条目", typ="check"), targ("out", "释放目录", advanced=True),
                 targ("json", "输出 JSON", typ="check")],
    },
    {
        "id": "rev_flutter_scan", "category": "reverse", "kit": "reverse-deep-kit", "group": "54_rev_deep",
        "name": "Flutter 产物识别",
        "desc": "识别 APK 内 libflutter/libapp/flutter_assets，或 raw ELF/PE/Mach-O 的 Dart AOT 快照特征与引擎版本。",
        "entry": "v2/tools/reverse/19_deep/flutter_scan.py", "status": "ready",
        "args": [beta3_file_arg("APK / libflutter.so / libapp.so / 二进制"), targ("max-mb", "最多读取 MB", typ="number", default="128", advanced=True),
                 targ("json", "输出 JSON", typ="check")],
    },
    {
        "id": "rev_ghidra_headless", "category": "reverse", "kit": "reverse-deep-kit", "group": "54_rev_deep",
        "name": "Ghidra Headless 反编译编排",
        "desc": "自动探测 Ghidra（参数/GHIDRA_HOME/PATH/常见目录），无头分析并导出 decompiled.c / functions.txt / summary.json；未安装时给出安装提示与命令模板。",
        "entry": "v2/tools/reverse/19_deep/ghidra_headless.py", "status": "ready",
        "args": [beta3_file_arg("待分析 ELF/PE/Mach-O 等"),
                 targ("ghidra-home", "Ghidra 根目录（留空自动探测）", advanced=True),
                 targ("out", "输出目录（留空临时目录）", advanced=True),
                 targ("timeout", "分析超时秒数", typ="number", default="120", advanced=True),
                 targ("max-funcs", "最多反编译函数数", typ="number", default="500", advanced=True),
                 targ("json", "输出 JSON", typ="check")],
    },
    {
        "id": "pwn_heap_triage", "category": "pwn", "kit": "pwn-heap-kit", "group": "82_pwn_heap",
        "name": "Pwn 堆题静态分诊",
        "desc": "静态分析 ELF 堆导入/malloc-free 菜单操作/候选堆利用技术评分，并从 --libc 或 GLIBC 版本需求推断 safe-linking、tcache key 与 hook 可用性。",
        "entry": "v2/tools/pwn/82_pwn_heap/heap_triage.py", "status": "ready",
        "args": [beta3_file_arg("目标 ELF 文件"), targ("libc", "对应 libc.so.6（可选，精确判断版本/特性）", typ="file", advanced=True),
                 targ("json", "输出 JSON", typ="check")],
    },
    {
        "id": "pwn_heap_planner", "category": "pwn", "kit": "pwn-heap-kit", "group": "82_pwn_heap",
        "name": "Pwn 堆利用路线规划",
        "desc": "按 tcache_poison/fastbin_dup/unsorted_leak/uaf/house_of_force/fsop/largebin_attack 或 auto 输出分步步骤、目标地址建议、glibc 坑点。",
        "entry": "v2/tools/pwn/82_pwn_heap/heap_planner.py", "status": "ready",
        "args": [
            targ("technique", "利用技术", typ="select", default="auto", allow_custom=True,
                 options=[{"value": "auto", "label": "auto（按操作/版本选择）"},
                          {"value": "tcache_poison", "label": "tcache poisoning"},
                          {"value": "fastbin_dup", "label": "fastbin dup"},
                          {"value": "unsorted_leak", "label": "unsorted bin 泄露"},
                          {"value": "uaf", "label": "UAF 重叠"},
                          {"value": "house_of_force", "label": "House of Force"},
                          {"value": "fsop", "label": "FSOP / stdout"},
                          {"value": "largebin_attack", "label": "large bin attack"}]),
            targ("libc-version", "glibc 版本（可自定义）", placeholder="2.31 / 2.35"),
            targ("safe-linking", "safe-linking", typ="select", default="auto", allow_custom=True,
                 options=[{"value": "auto", "label": "auto"}, {"value": "on", "label": "on"}, {"value": "off", "label": "off"}]),
            targ("ops", "已识别菜单操作（逗号分隔）", placeholder="add,edit,free,show"),
            targ("target", "目标", typ="select", default="auto", allow_custom=True,
                 options=[{"value": "auto", "label": "auto"}, {"value": "__free_hook", "label": "__free_hook"},
                          {"value": "__malloc_hook", "label": "__malloc_hook"}, {"value": "stdout", "label": "stdout / FSOP"},
                          {"value": "exit_funcs", "label": "__exit_funcs"}, {"value": "libc_leak", "label": "libc 泄露"}]),
            targ("arch", "架构", typ="select", default="amd64", allow_custom=True,
                 options=[{"value": "amd64", "label": "amd64"}, {"value": "i386", "label": "i386"}]),
            targ("json", "输出 JSON", typ="check"),
        ],
    },
    {
        "id": "pwn_heap_template", "category": "pwn", "kit": "pwn-heap-kit", "group": "82_pwn_heap",
        "name": "Pwn 堆利用 pwntools 模板",
        "desc": "生成 scripts/exp.py 骨架：按技术给出交互/泄露/写入 TODO、safe-linking 编解码辅助与 libc 版本分支；仅生成文本，不连接目标。",
        "entry": "v2/tools/pwn/82_pwn_heap/heap_template.py", "status": "ready",
        "args": [
            targ("technique", "利用技术", typ="select", default="tcache_poison", allow_custom=True,
                 options=[{"value": "tcache_poison", "label": "tcache poisoning"},
                          {"value": "fastbin_dup", "label": "fastbin dup"},
                          {"value": "unsorted_leak", "label": "unsorted bin 泄露"},
                          {"value": "uaf", "label": "UAF 重叠"},
                          {"value": "house_of_force", "label": "House of Force"},
                          {"value": "fsop", "label": "FSOP / stdout"},
                          {"value": "largebin_attack", "label": "large bin attack"}]),
            targ("host", "远端 host（仅写入模板）", default="127.0.0.1"),
            targ("port", "远端 port（仅写入模板）", typ="number", default="9999"),
            targ("arch", "架构", typ="select", default="amd64", allow_custom=True,
                 options=[{"value": "amd64", "label": "amd64"}, {"value": "i386", "label": "i386"}]),
            targ("libc-version", "glibc 版本（可自定义）", placeholder="2.31 / 2.35", advanced=True),
            targ("safe-linking", "safe-linking", typ="select", default="auto", allow_custom=True,
                 options=[{"value": "auto", "label": "auto"}, {"value": "on", "label": "on"}, {"value": "off", "label": "off"}]),
            targ("json", "输出 JSON", typ="check"),
        ],
    },
    {
        "id": "pwn_safe_link_calc", "category": "pwn", "kit": "pwn-heap-kit", "group": "82_pwn_heap",
        "name": "safe-linking fd 编解码",
        "desc": "计算 glibc ≥2.32 safe-linking 的 encoded fd = target ^ (fd_addr >> 12) 及解码，支持 64/32 位与关闭 safe-linking 对照。",
        "entry": "v2/tools/pwn/82_pwn_heap/safe_link_calc.py", "status": "ready",
        "args": [
            targ("mode", "模式", typ="select", default="encode", allow_custom=True,
                 options=[{"value": "encode", "label": "encode（编码）"}, {"value": "decode", "label": "decode（解码）"}]),
            targ("addr", "fd 字段地址（如 0x5555555592a0）", required=True),
            targ("target", "目标地址（encode 用）"),
            targ("value", "已编码 fd 值（decode 用）"),
            targ("safe-linking", "safe-linking", typ="select", default="on", allow_custom=True,
                 options=[{"value": "on", "label": "on"}, {"value": "off", "label": "off"}]),
            targ("bits", "指针位宽", typ="select", default="64", allow_custom=True,
                 options=[{"value": "64", "label": "64"}, {"value": "32", "label": "32"}]),
            targ("json", "输出 JSON", typ="check"),
        ],
    },
]

BETA4_TOOLS = [
    {
        "id": "kernel_triage", "category": "kernel", "kit": "kernel-qemu-kit", "group": "33_kernel_qemu",
        "name": "内核题静态分诊",
        "desc": "识别题目目录/文件中的 bzImage/Image/vmlinux、rootfs(cpio/ext)、.ko、config 与 QEMU 启动脚本，汇总保护开关、cmdline 与推荐工具链。",
        "entry": "v2/tools/kernel/33_kernel_qemu/kernel_triage.py", "status": "ready",
        "args": [
            targ("target", "内核题目目录或文件（bzImage/vmlinux/rootfs/.ko/config/run.sh）", typ="text", required=True,
                 placeholder=r"C:\ctf\kernel_chal 或 ...\bzImage"),
            targ("max-mb", "单文件最多读取 MB", typ="number", default="64", advanced=True),
            targ("json", "输出 JSON", typ="check"),
        ],
    },
    {
        "id": "kernel_rootfs_scan", "category": "kernel", "kit": "kernel-qemu-kit", "group": "33_kernel_qemu",
        "name": "内核 rootfs 扫描/安全解包",
        "desc": "解析 newc cpio / gzip / bzip2 / xz rootfs：列出 init、SUID、flag 候选与成员列表；--out 时仅解包安全相对路径的常规文件，不创建符号链接。",
        "entry": "v2/tools/kernel/33_kernel_qemu/kernel_rootfs_scan.py", "status": "ready",
        "args": [
            targ("file", "rootfs 文件（cpio/cpio.gz/cpio.xz/cpio.bz2）", typ="file", required=True),
            targ("out", "安全解包输出目录", typ="text", advanced=True, placeholder="scripts/kernel_rootfs"),
            targ("max-mb", "最多读取/解压 MB", typ="number", default="128", advanced=True),
            targ("max-entry-kb", "单成员扫描/解包上限 KB", typ="number", default="512", advanced=True),
            targ("max-entries", "最多解析成员数", typ="number", default="2000", advanced=True),
            targ("json", "输出 JSON", typ="check"),
        ],
    },
    {
        "id": "kernel_qemu_env", "category": "kernel", "kit": "kernel-qemu-kit", "group": "33_kernel_qemu",
        "name": "QEMU 环境探测",
        "desc": "探测本机 qemu-system-x86_64/i386/aarch64 可执行文件与版本，给出 KVM/HVF/WHPX/TCG 加速器建议；不启动虚拟机。",
        "entry": "v2/tools/kernel/33_kernel_qemu/kernel_qemu_env.py", "status": "ready",
        "args": [
            targ("qemu", "手动指定 QEMU 可执行文件（可选）", typ="text", advanced=True, placeholder=r"C:\Program Files\qemu\qemu-system-x86_64.exe"),
            targ("arch", "目标架构", typ="select", default="amd64", allow_custom=True,
                 options=[{"value": "amd64", "label": "amd64 (x86_64)"},
                          {"value": "i386", "label": "i386 (x86)"},
                          {"value": "arm64", "label": "arm64 (aarch64)"}]),
            targ("json", "输出 JSON", typ="check"),
        ],
    },
    {
        "id": "kernel_qemu_launch", "category": "kernel", "kit": "kernel-qemu-kit", "group": "33_kernel_qemu",
        "name": "内核 QEMU 启动编排",
        "desc": "自动发现内核镜像/rootfs 与现有 run.sh 参数，生成 launch.json、run.sh、run.ps1、kernel.gdb；默认只生成不执行，--run 才启动本地 QEMU（超时可控）。",
        "entry": "v2/tools/kernel/33_kernel_qemu/kernel_qemu_launch.py", "status": "ready",
        "args": [
            targ("target", "内核题目目录或文件", typ="text", required=True, placeholder=r"C:\ctf\kernel_chal"),
            targ("kernel", "手动指定内核镜像（可选）", typ="text", advanced=True),
            targ("initrd", "手动指定 rootfs/initrd（可选）", typ="text", advanced=True),
            targ("arch", "架构", typ="select", default="auto", allow_custom=True,
                 options=[{"value": "auto", "label": "auto（按镜像推断）"},
                          {"value": "amd64", "label": "amd64 (x86_64)"},
                          {"value": "i386", "label": "i386 (x86)"},
                          {"value": "arm64", "label": "arm64 (aarch64)"}]),
            targ("cpu", "自定义 -cpu（留空按保护生成）", typ="text", advanced=True, placeholder="kvm64,+smep,+smap"),
            targ("qemu", "手动指定 QEMU 可执行文件（可选）", typ="text", advanced=True),
            targ("protections", "保护预设（可逗号组合或自定义）", typ="select", default="full", allow_custom=True,
                 options=[{"value": "full", "label": "full（KASLR/SMEP/SMAP/KPTI 全开）"},
                          {"value": "off", "label": "off（关闭全部保护）"},
                          {"value": "no-kaslr", "label": "no-kaslr"},
                          {"value": "no-smep", "label": "no-smep"},
                          {"value": "no-smap", "label": "no-smap"},
                          {"value": "no-kpti", "label": "no-kpti"},
                          {"value": "debug", "label": "debug（全开 + -s -S 等 gdb）"}]),
            targ("append", "自定义内核 cmdline（可选）", typ="text", advanced=True, placeholder="console=ttyS0 quiet oops=panic panic=1"),
            targ("memory", "内存", typ="text", default="256M", advanced=True),
            targ("smp", "CPU 核数", typ="number", default="2", advanced=True),
            targ("extra-args", "额外 QEMU 参数", typ="text", advanced=True),
            targ("out-dir", "脚本输出目录", typ="text", default="scripts/qemu", advanced=True),
            targ("run", "生成后启动本地 QEMU（--run）", typ="check", advanced=True),
            targ("timeout", "--run 最长等待秒数", typ="number", default="20", advanced=True),
            targ("json", "输出 JSON", typ="check"),
        ],
    },
    {
        "id": "kernel_exp_template", "category": "kernel", "kit": "kernel-qemu-kit", "group": "33_kernel_qemu",
        "name": "内核利用模板生成",
        "desc": "按架构/保护/漏洞类型评估 5 条路线（modprobe_path/core_pattern/cred_overwrite/commit_creds/ret2usr）并自动评分选择，生成可编译 exp.c 脚手架（符号/gadget 宏、常见 flag 读取、notes.md 候选对比与理由）；只给 TODO 提示不自动提权。",
        "entry": "v2/tools/kernel/33_kernel_qemu/kernel_exp_template.py", "status": "ready",
        "args": [
            targ("route", "利用路线", typ="select", default="auto", allow_custom=True,
                 options=[{"value": "auto", "label": "auto（按架构/保护/漏洞评分选择）"},
                          {"value": "modprobe_path", "label": "modprobe_path 覆写"},
                          {"value": "core_pattern", "label": "core_pattern 管道"},
                          {"value": "cred_overwrite", "label": "current->cred 覆写"},
                          {"value": "commit_creds", "label": "内核 ROP → commit_creds"},
                          {"value": "ret2usr", "label": "ret2usr（SMEP/SMAP 关闭）"}]),
            targ("arch", "架构", typ="select", default="amd64", allow_custom=True,
                 options=[{"value": "amd64", "label": "amd64 (x86_64)"},
                          {"value": "i386", "label": "i386 (x86)"},
                          {"value": "arm64", "label": "arm64 (aarch64)"}]),
            targ("vuln", "漏洞类型", typ="select", default="unknown", allow_custom=True,
                 options=[{"value": "unknown", "label": "unknown（未确认）"},
                          {"value": "arb-write", "label": "arb-write（任意写）"},
                          {"value": "stack-overflow", "label": "stack-overflow（栈溢出）"},
                          {"value": "uaf", "label": "uaf（释放后使用）"},
                          {"value": "double-free", "label": "double-free（双重释放）"},
                          {"value": "oob-read/write", "label": "oob-read/write（越界读写）"},
                          {"value": "null-deref", "label": "null-deref（空指针解引用）"}]),
            targ("kaslr", "KASLR 状态", typ="select", default="unknown", allow_custom=True,
                 options=[{"value": "unknown", "label": "unknown"}, {"value": "on", "label": "on"}, {"value": "off", "label": "off"}]),
            targ("smep", "SMEP 状态", typ="select", default="unknown", allow_custom=True,
                 options=[{"value": "unknown", "label": "unknown"}, {"value": "on", "label": "on"}, {"value": "off", "label": "off"}]),
            targ("smap", "SMAP 状态", typ="select", default="unknown", allow_custom=True,
                 options=[{"value": "unknown", "label": "unknown"}, {"value": "on", "label": "on"}, {"value": "off", "label": "off"}]),
            targ("kpti", "KPTI 状态", typ="select", default="unknown", allow_custom=True,
                 options=[{"value": "unknown", "label": "unknown"}, {"value": "on", "label": "on"}, {"value": "off", "label": "off"}]),
            targ("static-umh", "STATIC_USERMODEHELPER", typ="select", default="unknown", allow_custom=True,
                 options=[{"value": "unknown", "label": "unknown"}, {"value": "on", "label": "on"}, {"value": "off", "label": "off"}]),
            targ("out-dir", "输出目录", typ="text", default="scripts/kernel_exp", advanced=True),
            targ("json", "输出 JSON", typ="check"),
        ],
    },
]

KERNEL_QEMU_CONTRACTS = {
    "kernel_triage": {
        "consumes": [consume("target.file", "target", "内核题目目录或文件", required=True)],
        "produces": [
            produce("kernel.kind", "kind", "内核题资产类型"),
            produce("kernel.is_kernel", "is_kernel", "是否识别为内核题"),
            produce("kernel.version", "kernel.version", "Linux 内核版本"),
            produce("kernel.arch", "kernel.arch", "内核架构"),
            produce("kernel.image", "kernel.image", "主内核镜像路径"),
            produce("kernel.rootfs", "rootfs.path", "主 rootfs 路径"),
            produce("kernel.rootfs_format", "rootfs.format", "rootfs 格式"),
            produce("kernel.kaslr", "protections.kaslr", "KASLR 状态"),
            produce("kernel.smep", "protections.smep", "SMEP 状态"),
            produce("kernel.smap", "protections.smap", "SMAP 状态"),
            produce("kernel.kpti", "protections.kpti", "KPTI 状态"),
            produce("kernel.static_umh", "protections.static_usermodehelper", "STATIC_USERMODEHELPER 状态"),
            produce("kernel.recommended_tools", "recommended_tools", "推荐内核工具链", transform="join"),
            produce("kernel.summary", "summary", "分诊摘要"),
        ],
        "next": ["kernel_rootfs_scan", "kernel_qemu_env", "kernel_qemu_launch", "kernel_exp_template"],
    },
    "kernel_rootfs_scan": {
        "consumes": [consume("kernel.rootfs", "file", "rootfs 路径", required=True)],
        "produces": [
            produce("kernel.rootfs_init", "init_files[0].path", "rootfs init 脚本"),
            produce("kernel.rootfs_entries", "files_count", "rootfs 文件数", transform="int"),
            produce("kernel.rootfs_flags", "flags", "rootfs 内扫描到的 flag", transform="join"),
            produce("kernel.rootfs_summary", "summary", "rootfs 扫描摘要"),
        ],
        "next": ["kernel_qemu_launch", "kernel_exp_template"],
    },
    "kernel_qemu_env": {
        "consumes": [consume("kernel.arch", "arch", "目标架构", default="amd64")],
        "produces": [
            produce("kernel.qemu_available", "available", "QEMU 是否可用"),
            produce("kernel.qemu_binary", "qemu_binary", "QEMU 可执行文件"),
            produce("kernel.qemu_version", "qemu_version", "QEMU 版本"),
            produce("kernel.qemu_accel", "accel.recommended", "建议加速器"),
            produce("kernel.qemu_summary", "summary", "QEMU 环境摘要"),
        ],
        "next": ["kernel_qemu_launch"],
    },
    "kernel_qemu_launch": {
        "consumes": [
            consume("target.file", "target", "内核题目目录或文件", required=True),
            consume("kernel.arch", "arch", "目标架构", default="auto"),
            consume("kernel.qemu_binary", "qemu", "QEMU 可执行文件"),
        ],
        "produces": [
            produce("kernel.qemu_arch", "arch", "QEMU 目标架构"),
            produce("kernel.qemu_script", "script_path", "生成的启动脚本路径"),
            produce("kernel.qemu_cmdline", "append", "最终内核 cmdline"),
            produce("kernel.qemu_command", "command", "等价 QEMU 命令"),
            produce("kernel.qemu_summary", "summary", "QEMU 编排摘要"),
        ],
        "next": ["kernel_exp_template"],
    },
    "kernel_exp_template": {
        "consumes": [
            consume("kernel.route", "route", "利用路线", default="auto"),
            consume("kernel.arch", "arch", "架构", default="amd64"),
            consume("kernel.vuln", "vuln", "漏洞类型", default="unknown"),
            consume("kernel.kaslr", "kaslr", "KASLR 状态", default="unknown"),
            consume("kernel.smep", "smep", "SMEP 状态", default="unknown"),
            consume("kernel.smap", "smap", "SMAP 状态", default="unknown"),
            consume("kernel.kpti", "kpti", "KPTI 状态", default="unknown"),
            consume("kernel.static_umh", "static-umh", "STATIC_USERMODEHELPER 状态", default="unknown"),
        ],
        "produces": [
            produce("kernel.route", "route", "选定的利用路线"),
            produce("kernel.route_reason", "route_reason", "路线选择理由与评分"),
            produce("kernel.exp_path", "exp_path", "生成的 exp.c 路径"),
            produce("kernel.exp_summary", "summary", "利用模板摘要"),
        ],
        "next": [],
    },
}
for tid, c in KERNEL_QEMU_CONTRACTS.items():
    CONTRACTS[tid] = {"direction": "pwn", "scan": False, "branches": [], **c}

REVERSE_DEEP_CONTRACTS = {
    "rev_deep_triage": {
        "consumes": [consume("target.file", "file", "目标文件（本地路径）", required=True)],
        "produces": [
            produce("rev.family", "primary.id", "主载体类型"),
            produce("rev.recommended_tools", "recommended_tools", "推荐工具链", transform="join"),
            produce("rev.flags", "flags", "静态扫描到的 flag"),
        ],
        "next": ["rev_godot_pck", "rev_unity_meta", "rev_dotnet_meta", "rev_pyinstaller", "rev_flutter_scan", "rev_ghidra_headless"],
    },
    "rev_godot_pck": {
        "consumes": [consume("target.file", "file", "Godot PCK/内嵌 PCK 文件", required=True)],
        "produces": [produce("rev.flags", "flags", "PCK 文本/flag"), produce("rev.family", "pack_format", "PCK 格式版本")],
        "next": ["rev_deep_triage", "rev_ghidra_headless"],
    },
    "rev_unity_meta": {
        "consumes": [consume("target.file", "file", "Unity metadata/载体文件", required=True)],
        "produces": [produce("rev.flags", "flags", "metadata 中扫描到的 flag"), produce("rev.family", "version", "metadata 版本")],
        "next": ["rev_deep_triage"],
    },
    "rev_dotnet_meta": {
        "consumes": [consume("target.file", "file", ".NET 程序/元数据", required=True)],
        "produces": [produce("rev.flags", "flags", ".NET #US 扫描到的 flag")],
        "next": ["rev_deep_triage"],
    },
    "rev_pyinstaller": {
        "consumes": [consume("target.file", "file", "PyInstaller 打包文件", required=True)],
        "produces": [produce("rev.flags", "flags", "CArchive 扫描到的 flag"), produce("rev.family", "pyvers", "Python 版本")],
        "next": ["rev_deep_triage"],
    },
    "rev_flutter_scan": {
        "consumes": [consume("target.file", "file", "APK/Flutter 产物", required=True)],
        "produces": [produce("rev.family", "kind", "Flutter 产物类型"), produce("rev.flags", "flags", "扫描到的 flag")],
        "next": ["rev_deep_triage"],
    },
    "rev_ghidra_headless": {
        "consumes": [consume("target.file", "file", "待分析文件", required=True)],
        "produces": [
            produce("rev.ghidra_available", "available", "Ghidra 是否可用"),
            produce("rev.ghidra_functions", "functions_count", "反编译函数数", transform="int"),
            produce("rev.flags", "flags", "反编译文本扫描到的 flag"),
        ],
        "next": ["rev_deep_triage"],
    },
}
for tid, c in REVERSE_DEEP_CONTRACTS.items():
    CONTRACTS[tid] = {"direction": "reverse", "scan": False, "branches": [], **c}

CONTRACTS["pwn_heap_triage"] = {
    "direction": "pwn", "scan": False, "branches": [],
    "consumes": [consume("target.file", "file", "目标 ELF 文件", required=True)],
    "produces": [
        produce("pwn.heap_primitive", "primitive", "首选堆利用技术"),
        produce("pwn.heap_ops", "op_summary", "已识别菜单操作", transform="join"),
        produce("pwn.heap_libc", "libc.version", "glibc 版本"),
        produce("pwn.heap_candidates", "recommended_techniques", "候选技术排序", transform="join"),
        produce("pwn.heap_safe_linking", "libc.features.safe_linking", "safe-linking 是否启用"),
        produce("pwn.heap_hooks", "libc.features.hooks_available", "hooks 是否可用"),
    ],
    "next": ["pwn_heap_planner", "pwn_heap_template"],
}
CONTRACTS["pwn_heap_planner"] = {
    "direction": "pwn", "scan": False, "branches": [],
    "consumes": [
        consume("pwn.heap_technique", "technique", "利用技术", default="auto"),
        consume("pwn.heap_libc", "libc-version", "glibc 版本"),
        consume("pwn.heap_ops", "ops", "菜单操作"),
        consume("pwn.heap_safe_linking", "safe-linking", "safe-linking", default="auto"),
    ],
    "produces": [
        produce("pwn.heap_target", "target", "目标地址/符号"),
        produce("pwn.heap_plan_summary", "summary", "路线摘要"),
    ],
    "next": ["pwn_heap_template"],
}
CONTRACTS["pwn_heap_template"] = {
    "direction": "pwn", "scan": False, "branches": [],
    "consumes": [
        consume("pwn.heap_technique", "technique", "利用技术", default="tcache_poison"),
        consume("pwn.heap_libc", "libc-version", "glibc 版本"),
        consume("pwn.heap_host", "host", "远端 host", default="127.0.0.1"),
        consume("pwn.heap_port", "port", "远端 port", default="9999"),
        consume("pwn.heap_arch", "arch", "架构", default="amd64"),
    ],
    "produces": [],
    "next": [],
}
CONTRACTS["pwn_safe_link_calc"] = {
    "direction": "pwn", "scan": False, "branches": [],
    "consumes": [
        consume("pwn.heap_sl_mode", "mode", "模式", default="encode"),
        consume("pwn.heap_sl_addr", "addr", "fd 字段地址", required=True),
        consume("pwn.heap_sl_target", "target", "目标地址"),
        consume("pwn.heap_sl_value", "value", "已编码 fd 值"),
    ],
    "produces": [produce("pwn.heap_sl_result", "encoded", "编码结果")],
    "next": [],
}


PACKAGES = [
    {
        "id": "core", "name": "核心引擎", "desc": "Rust core：工作区/事实黑板/manifest v2/调度/白名单 + Python sidecar",
        "tier": "core", "directions": [], "default_enabled": True,
        "asset": "ctfkit-2.1.0-rc2-core.zip", "size_hint": "随安装包内置",
        "python_deps": [],
    },
    {"id": "web", "name": "Web 方向包", "desc": "SQLi/XSS/命令注入/文件上传等 Web 工具", "tier": "default",
     "directions": ["web"], "default_enabled": True, "asset": "ctfkit-2.1.0-rc2-pack-web.zip", "size_hint": "~8MB"},
    {"id": "pwn", "name": "Pwn 方向包", "desc": "栈/堆/格式化串/ROP + 内核 QEMU 编排（triage/rootfs/launch/template）", "tier": "default",
     "directions": ["pwn"], "default_enabled": True, "asset": "ctfkit-2.1.0-rc2-pack-pwn.zip", "size_hint": "~6MB",
     "python_deps": ["z3-solver", "sympy"]},
    {"id": "crypto", "name": "Crypto 方向包", "desc": "RSA/AES/格/哈希与编码", "tier": "default",
     "directions": ["crypto"], "default_enabled": True, "asset": "ctfkit-2.1.0-rc2-pack-crypto.zip", "size_hint": "~5MB",
     "python_deps": ["z3-solver", "sympy"]},
    {"id": "reverse", "name": "Reverse 方向包", "desc": "Ghidra headless 编排 + 多载体 triage（Wasm/Flutter/Godot/Android）", "tier": "default",
     "directions": ["reverse"], "default_enabled": True, "asset": "ctfkit-2.1.0-rc2-pack-reverse.zip", "size_hint": "~7MB",
     "python_deps": ["z3-solver", "sympy"]},
    {"id": "misc", "name": "Misc 方向包", "desc": "隐写/编码/压缩包/杂项", "tier": "default",
     "directions": ["misc"], "default_enabled": True, "asset": "ctfkit-2.1.0-rc2-pack-misc.zip", "size_hint": "~6MB",
     "python_deps": ["sympy"]},
    {"id": "traffic", "name": "Traffic 方向包", "desc": "流量分析/协议解析/pcap", "tier": "default",
     "directions": ["traffic"], "default_enabled": True, "asset": "ctfkit-2.1.0-rc2-pack-traffic.zip", "size_hint": "~5MB"},
    {"id": "ai-security", "name": "AI Security 方向包", "desc": "攻防双模式：防御自查 + 攻击端工作台（提示注入/文档投毒/Tokenizer/模型文件/MCP 审计）", "tier": "default",
     "directions": ["ai-security"], "default_enabled": True, "asset": "ctfkit-2.1.0-rc2-pack-ai-security.zip", "size_hint": "~5MB"},
    {"id": "academy", "name": "学院/靶场包", "desc": "VulnLab 本地靶场 + 新手学院课程（按需下载）", "tier": "ondemand",
     "directions": ["academy", "lab"], "default_enabled": False, "asset": "ctfkit-2.1.0-rc2-pack-academy.zip", "size_hint": "~12MB"},
    {"id": "cloud", "name": "云原生方向包", "desc": "k8s/容器/云元数据（按需下载）", "tier": "ondemand",
     "directions": ["cloud"], "default_enabled": False, "asset": "ctfkit-2.1.0-rc2-pack-cloud.zip", "size_hint": "~4MB"},
    {"id": "chain", "name": "区块链方向包", "desc": "EVM/Solana 合约与交易（按需下载）", "tier": "ondemand",
     "directions": ["chain"], "default_enabled": False, "asset": "ctfkit-2.1.0-rc2-pack-chain.zip", "size_hint": "~4MB"},
    {"id": "mobile", "name": "移动端方向包", "desc": "Android/鸿蒙逆向（按需下载）", "tier": "ondemand",
     "directions": ["mobile"], "default_enabled": False, "asset": "ctfkit-2.1.0-rc2-pack-mobile.zip", "size_hint": "~4MB"},
    {"id": "ops", "name": "运维方向包", "desc": "WSL/Docker/SSH 探测与运维辅助（按需下载）", "tier": "ondemand",
     "directions": ["ops"], "default_enabled": False, "asset": "ctfkit-2.1.0-rc2-pack-ops.zip", "size_hint": "~3MB"},
    {"id": "full-offline", "name": "离线全量扩展包", "desc": "全部方向 + 按需包 + 真题回归集，离线环境一次装齐", "tier": "ondemand",
     "directions": ["*"], "default_enabled": False, "asset": "ctfkit-2.1.0-rc2-offline-full.zip", "size_hint": "~90MB"},
]


# rc1 后续巡检：1.x 遗留的主动扫描/注入/发包工具此前没有机器契约，contract.scan 默认 false，
# 导致公网目标首次普通访问授权后，扫描/注入工具不再触发「公网扫描二次确认」。
# 这里为这些主动探测类工具补齐 scan=True（不改 Plan 方向，不扩 CONTRACTS 计数）。
SCAN_EXTRA = {
    "blind_speed",
    "dir_scan",
    "header_scan",
    "hdr_inject",
    "json_probe",
    "nosql_probe",
    "param_scan",
    "raw_replay",
    "req_send",
    "waf_fingerprint",
    "web_cors_probe",
    "web_graphql_introspect",
    "web_host_header_probe",
    "web_open_redirect_probe",
    "auto_dir_bust",
    "auto_http_batch",
    "auto_batch_targets",
    "auto_pipeline",
    "auto_recipe_run",
    "auto_lab_smoke",
    "auto_lab_patrol",
    "auto_port_probe",
}


def main():
    m = json.load(open(SRC, encoding="utf-8"))
    tools = m["tools"] + EXTRA_TOOLS + BETA3_TOOLS + BETA4_TOOLS
    # beta2：SSTI 扫描使用 v2 副本（修复页面自带 "49" 漏报），不改 1.x 脚本与 checksum
    # rc1 巡检：1.x 遗留工具补齐 select 自定义输入与正确选项值（utf16 → utf16le，架构补全）
    for t in tools:
        if t["id"] == "ssti_scan":
            t["entry"] = "v2/tools/web/17_ssti/ssti_scan.py"
        elif t["id"] == "unicode_extract":
            for a in t.get("args", []):
                if a.get("key") == "enc":
                    a["label"] = "编码：both / gbk / utf16le"
                    a["allowCustom"] = True
                    a["options"] = [
                        {"value": "both", "label": "both（GBK + UTF-16LE，默认）"},
                        {"value": "gbk", "label": "gbk（中文 GBK）"},
                        {"value": "utf16le", "label": "utf16le（UTF-16LE 宽字符）"},
                    ]
        elif t["id"] == "capstone_dump":
            for a in t.get("args", []):
                if a.get("key") == "arch":
                    a["label"] = "架构：x64 / x86 / arm64 / arm / thumb / mips"
                    a["allowCustom"] = True
                    a["options"] = [
                        {"value": "x64", "label": "x64"},
                        {"value": "x86", "label": "x86"},
                        {"value": "arm64", "label": "arm64"},
                        {"value": "arm", "label": "arm"},
                        {"value": "thumb", "label": "thumb"},
                        {"value": "mips", "label": "mips"},
                    ]
    by_id = {t["id"]: t for t in tools}
    missing = [tid for tid in CONTRACTS if tid not in by_id]
    if missing:
        print("[!] 契约引用了不存在的工具:", missing)
        sys.exit(1)

    for t in tools:
        entry = os.path.join(REPO, t["entry"]) if t["entry"].startswith("v2/") else os.path.join(REPO, "scripts", t["entry"])
        if not os.path.exists(entry):
            print("[!] 工具脚本不存在:", t["id"], t["entry"])
            sys.exit(1)
        # 巡检修复：checksum 必须反映当前入口脚本内容（1.x 旧清单里 9 个脚本已改动、32 个新工具空缺）
        with open(entry, "rb") as ef:
            t["checksum"] = hashlib.sha256(ef.read()).hexdigest()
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
        if t["id"] in SCAN_EXTRA:
            c["scan"] = True
        t["contract"] = c

    # 巡检不变量：SCAN_EXTRA 引用的工具必须存在且已标记 scan=True
    for tid in SCAN_EXTRA:
        if tid not in by_id:
            print("[!] SCAN_EXTRA 引用了不存在的工具:", tid)
            sys.exit(1)
        assert by_id[tid]["contract"].get("scan") is True, tid

    # 校验 13 个 SQLi 工具契约完整
    for tid in CONTRACTS:
        c = by_id[tid]["contract"]
        assert c["consumes"], f"{tid} 缺 consumes"
        assert isinstance(c["produces"], list), f"{tid} 缺 produces"
        assert isinstance(c["next"], list), f"{tid} 缺 next"

    # rc1 巡检不变量：所有 select 必须同时提供自定义输入框；契约 consumes 的 arg 必须声明在 tool.args
    for t in tools:
        keys = {a["key"] for a in t.get("args", [])}
        for a in t.get("args", []):
            if a.get("type") == "select":
                assert a.get("allowCustom"), f"{t['id']}.{a['key']} 是 select 但未允许自定义输入"
                assert a.get("options"), f"{t['id']}.{a['key']} select 缺少预设选项"
        for c in t["contract"].get("consumes", []):
            if c.get("arg"):
                assert c["arg"] in keys, f"{t['id']} 契约 consumes {c.get('key')} 绑定了不存在的参数 {c['arg']}"

    hashes = {}
    if os.path.exists(SHA_FILE):
        with open(SHA_FILE, encoding="utf-8") as f:
            hashes = json.load(f).get("assets", {})

    out = {
        "schema": 2,
        "app": {"name": m["app"]["name"], "version": VERSION, "binary": m["app"].get("binary", "ctfkit")},
        "directions": m.get("directions", []),
        "packages": [
            {
                **p,
                "url_template": "https://github.com/axiuci25-lang/ctfkit/releases/download/v{version}/{asset}",
                "sha256": hashes.get(p["asset"]),
            }
            for p in PACKAGES
        ],
        "tools": tools,
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print(f"[+] 写出 {OUT}：{len(tools)} 工具（含 beta2 新增 {len(EXTRA_TOOLS)} 个 + beta3 新增 {len(BETA3_TOOLS)} 个 + beta4 新增 {len(BETA4_TOOLS)} 个），{len(CONTRACTS)} 个 Web/Reverse/Pwn/Crypto/Misc/Traffic 契约，{len(PACKAGES)} 个插件包")


if __name__ == "__main__":
    main()