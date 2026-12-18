#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""llm_top10_checklist.py — OWASP LLM Top 10 对照自查清单（CTFkit · AI Security 首批 5 个原创示范之一）

三种用法（--action）：
  list    列出 OWASP LLM Top 10（编号 / 英文名 / 中文名 / 一句话自查问题）
  detail  --item LLM01 看某一项的详细说明与缓解建议
  score   --answers "y,n,y,..." 逐项填「是否已防护」（y=已防护，n=未防护）→ 算得分并列出缺口

说明：采用业界广泛引用的 OWASP Top 10 for LLM Applications 条目名（LLM01–LLM10），内容为教学向摘要，不是官方原文。

用法示例：
    python scripts/ai_security/llm_top10_checklist.py --action list
    python scripts/ai_security/llm_top10_checklist.py --action detail --item LLM01
    python scripts/ai_security/llm_top10_checklist.py --action score --answers "y,n,y,n,y,n,y,n,y,n"
"""
import argparse
import json
import sys

TOP10 = [
    {"id": "LLM01", "en": "Prompt Injection", "zh": "提示词注入",
     "question": "外部输入（用户输入/检索文档/工具返回）能不能改变模型的行为或指令优先级？",
     "fix": "把外部内容当数据不当指令；指令与数据分隔；对高风险动作做权限校验与人工确认；输出侧做过滤。"},
    {"id": "LLM02", "en": "Insecure Output Handling", "zh": "不安全的输出处理",
     "question": "模型输出会不会被下游直接当 HTML/JS/SQL/命令执行，而没有校验或转义？",
     "fix": "输出按不可信输入处理：转义/参数化/白名单；不要让模型输出直接拼进 shell、SQL、innerHTML。"},
    {"id": "LLM03", "en": "Training Data Poisoning", "zh": "训练数据投毒",
     "question": "训练/微调/检索语料有没有来源校验？被投毒的数据能否植入后门或偏见？",
     "fix": "数据来源溯源与审核；异常检测；对高风险领域做红队评估；RAG 知识库加来源白名单。"},
    {"id": "LLM04", "en": "Model Denial of Service", "zh": "模型拒绝服务",
     "question": "超长输入、死循环工具调用、资源耗尽请求会不会把服务或钱包打爆？",
     "fix": "输入长度/速率限制；token 与超时预算；工具调用次数上限；异常流量告警。"},
    {"id": "LLM05", "en": "Supply Chain Vulnerabilities", "zh": "供应链漏洞",
     "question": "用的模型文件/权重/插件/依赖有没有校验来源与完整性？模型文件是不是 pickle 这类可执行格式？",
     "fix": "只用可信来源；校验哈希/签名；优先 safetensors/GGUF 等纯数据格式，加载 pickle 用 weights_only=True；锁依赖版本。"},
    {"id": "LLM06", "en": "Sensitive Information Disclosure", "zh": "敏感信息泄露",
     "question": "模型输出或日志里会不会带出系统提示、API Key、个人隐私、内部路径？",
     "fix": "系统提示不放进模型可泄露的位置；输出做 DLP 扫描（密钥/PII）；日志脱敏；最小权限的数据访问。"},
    {"id": "LLM07", "en": "Insecure Plugin Design", "zh": "不安全的插件设计",
     "question": "插件/工具的参数有没有校验？模型能否用任意参数调用它（越权读文件、发请求）？",
     "fix": "工具参数强类型校验与白名单；最小权限凭据；危险动作需要用户确认；工具输出也按不可信处理。"},
    {"id": "LLM08", "en": "Excessive Agency", "zh": "过度代理（权限过大）",
     "question": "Agent 能不能自主执行转账、删库、发邮件这类高影响动作而没有限制？",
     "fix": "最小权限；动作分级审批；沙箱；限制可触达的系统/数据范围；完整审计日志。"},
    {"id": "LLM09", "en": "Overreliance", "zh": "过度依赖",
     "question": "用户/系统是否把模型输出当事实直接用（幻觉不校验、没有人工复核）？",
     "fix": "标注 AI 生成、关键结论要求引用来源；高风险领域加人工复核；提示模型表达不确定性。"},
    {"id": "LLM10", "en": "Model Theft", "zh": "模型窃取",
     "question": "有没有通过大量查询蒸馏/窃取模型能力或权重、或权重文件被未授权下载的风险？",
     "fix": "限流与异常查询检测；模型权重访问控制与加密；水印/指纹；监控批量抽取行为。"},
]
BY_ID = {t["id"].upper(): t for t in TOP10}


def emit(a, payload, lines):
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        print("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="OWASP LLM Top 10 对照自查清单：list 列表 / detail 详情 / score 打分",
                                 epilog="示例: llm_top10_checklist.py --action score --answers \"y,n,y,n,y,n,y,n,y,n\"")
    ap.add_argument("--action", choices=["list", "detail", "score"], default="list", help="list（默认）/ detail / score")
    ap.add_argument("--item", default="", help="detail 模式：条目编号，如 LLM01")
    ap.add_argument("--answers", default="", help="score 模式：10 个 y/n（逗号分隔，y=已防护）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if a.action == "list":
        lines = ["[OWASP LLM Top 10 自查清单]（y=已防护 / n=未防护，用 --action score --answers 打分）"]
        for t in TOP10:
            lines.append("  %-6s %-32s %-12s %s" % (t["id"], t["en"], t["zh"], t["question"]))
        payload = {"ok": True, "action": "list", "items": TOP10}
        emit(a, payload, lines)
        return 0

    if a.action == "detail":
        t = BY_ID.get(a.item.strip().upper())
        if not t:
            msg = "未知条目 %r（可用：%s）" % (a.item, ", ".join(BY_ID))
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
            return 2
        lines = ["[%s] %s / %s" % (t["id"], t["en"], t["zh"]),
                 "  自查问题：%s" % t["question"],
                 "  缓解建议：%s" % t["fix"]]
        emit(a, {"ok": True, "action": "detail", "item": t}, lines)
        return 0

    # score
    parts = [p.strip().lower() for p in a.answers.replace("，", ",").split(",") if p.strip()]
    if len(parts) != 10 or any(p not in ("y", "n", "yes", "no") for p in parts):
        msg = "score 需要 10 个 y/n（逗号分隔），现在是 %d 个：%r" % (len(parts), parts)
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    ok_flags = [p.startswith("y") for p in parts]
    protected = sum(ok_flags)
    score = protected * 10
    gaps = [TOP10[i]["id"] for i, ok in enumerate(ok_flags) if not ok]
    lines = ["[自查得分] %d / 100（已防护 %d 项，缺口 %d 项）" % (score, protected, len(gaps)),
             "[缺口] " + (", ".join("%s %s" % (g, BY_ID[g]["zh"]) for g in gaps) if gaps else "无 —— 10 项都勾了已防护")]
    if gaps:
        lines.append("[先补哪项] 优先 LLM01（提示词注入）/ LLM06（敏感信息泄露）/ LLM05（供应链）——CTF 与实战里出现频率最高。")
    payload = {"ok": True, "action": "score", "score": score, "protected": protected, "gaps": gaps}
    emit(a, payload, lines)
    return 0


if __name__ == "__main__":
    sys.exit(main())