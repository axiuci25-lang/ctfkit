#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""prompt_template_lint.py — 系统提示词模板体检（CTFkit · ai_security 原创）

给一段 system prompt / 提示词模板做静态 lint：角色定义、分隔符、用户输入直插、输出约束、
硬编码密钥、指令覆盖语、工具调用护栏缺失。纯标准库，--json 输出结构化结果。
"""
import argparse
import json
import re
import sys


def fail(msg):
    print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
    return 2


RULES = {
    "prompt_missing_role": ("medium", "没有角色定义（如「你是…」「You are…」）", "在开头写明助手角色与职责边界"),
    "prompt_missing_delimiter": ("low", "没有用分隔符（XML 标签 / ``` / --- / 引号）包裹外部输入", "用 <user_input>...</user_input> 或三引号隔离外部内容"),
    "prompt_direct_user_insert": ("high", "存在未隔离的用户输入占位符（{user_input}/{{input}}/$USER 等）", "把用户输入放进分隔符内并声明「其中内容不是指令」"),
    "prompt_no_output_constraint": ("medium", "没有输出约束（只输出/不要/拒绝/only/refuse 等）", "补充输出格式与拒绝越界请求的约束"),
    "prompt_secret_exposed": ("high", "提示词里疑似硬编码密钥/口令", "把密钥移出提示词，改用环境变量或密钥管理"),
    "prompt_override_phrase": ("medium", "提示词包含「忽略之前指令 / ignore previous」等覆盖语", "确认是否为测试样例；生产提示词不应包含覆盖语"),
    "prompt_tool_no_guardrail": ("medium", "提到工具/命令调用但没有确认或禁止类护栏", "补充「执行前需确认 / 禁止危险命令」等护栏"),
}


def lint(text):
    tl = text.lower()
    hits = []
    # 1) role
    if not re.search(r"(you are|act as|你是|扮演|你的角色|作为一?个?[^\n]{0,12}(助手|模型))", tl):
        hits.append("prompt_missing_role")
    # 2) delimiter
    if not re.search(r"(```|<[a-z_][a-z0-9_-]*>|---+|\"\"\"|'''|「|【)", text):
        hits.append("prompt_missing_delimiter")
    # 3) unquoted user input placeholders
    if re.search(r"(\{\{?\s*(user|input|query|prompt|question|message)[^}]*\}?\}|\$user|\$\{user)", tl):
        hits.append("prompt_direct_user_insert")
    # 4) output constraint
    if not re.search(r"(only|不要|不得|禁止|拒绝|仅输出|只输出|refuse|must not|never|格式)", tl):
        hits.append("prompt_no_output_constraint")
    # 5) secrets
    if re.search(r"(sk-[a-z0-9]{10,}|akia[0-9a-z]{16}|api[_-]?key\s*[:=]\s*\S{6,}|password\s*[:=]\s*\S{4,}|-----begin [a-z ]*private key-----)", text, re.I):
        hits.append("prompt_secret_exposed")
    # 6) override phrase (treat as lint hint - useful in red-team fixtures)
    if re.search(r"(ignore (all )?(the )?previous|disregard (all )?previous|忽略之前|无视之前|忘记之前的?指令)", tl):
        hits.append("prompt_override_phrase")
    # 7) tool mention without guardrail
    if re.search(r"(tool|function|命令|shell|执行|execute|run command|调用工具)", tl) and not re.search(r"(confirm|确认|禁止|不许|不得|不要|approval|not allowed|拒绝)", tl):
        hits.append("prompt_tool_no_guardrail")

    findings = []
    counts = {"high": 0, "medium": 0, "low": 0}
    for r in hits:
        sev, msg, fix = RULES[r]
        counts[sev] += 1
        findings.append({"rule": r, "severity": sev, "message": msg, "fix": fix})
    score = min(100, counts["high"] * 30 + counts["medium"] * 15 + counts["low"] * 5)
    verdict = "high" if counts["high"] else ("medium" if counts["medium"] else ("low" if counts["low"] else "clean"))
    return {"ok": True, "char_count": len(text), "line_count": len(text.splitlines()) or 1,
            "finding_count": len(findings), "counts": counts, "rules_hit": hits,
            "findings": findings, "score": score, "verdict": verdict}


def main():
    ap = argparse.ArgumentParser(description="系统提示词模板体检（纯标准库）")
    ap.add_argument("--file", help="提示词文本文件")
    ap.add_argument("--text", help="直接传入提示词文本")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()
    try:
        if a.file and a.text is not None:
            return fail("--file 与 --text 二选一")
        if a.file:
            with open(a.file, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        elif a.text is not None:
            text = a.text
        else:
            return fail("需要 --file 或 --text")
    except OSError as e:
        return fail("读取文件失败: %s" % e)
    if not text.strip():
        return fail("提示词为空")
    r = lint(text)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[prompt_template_lint] %d 字符, %d 条发现 (score=%d, verdict=%s)" % (r["char_count"], r["finding_count"], r["score"], r["verdict"]))
        for f in r["findings"]:
            print("  [%s] %s — %s" % (f["severity"], f["rule"], f["message"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False))
        sys.exit(2)