#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent_tool_risk.py — Agent 工具清单权限风险评估（CTFkit · AI Security 扩展原创）

输入一份「Agent 能调用的工具/插件清单」，每个工具一行：`工具名: 能力1,能力2`，例如：
    shell: exec
    file: read_file,write_file,delete
    browser: network
    payment: transfer
按能力加权打分（封顶 100）→ 风险等级 + 该加什么护栏（LLM07/LLM08 自助检查）。

用法示例：
    python scripts/ai_security/agent_tool_risk.py --tools "shell: exec
    file: read_file,write_file
    web: network"
"""
import argparse
import json
import sys

WEIGHTS = {
    "shell": 20, "exec": 20, "cmd": 20, "code": 20,
    "delete": 20, "rm": 20,
    "transfer": 25, "payment": 25, "pay": 25,
    "write_file": 12, "write": 12, "file_write": 12,
    "network": 14, "http": 14, "curl": 14, "webhook": 10,
    "admin": 16, "sudo": 20,
    "db": 12, "sql": 12, "execute_sql": 14,
    "read_file": 10, "read": 10, "browser": 10, "email": 10, "send_email": 10,
}


def parse_tools(text: str):
    out = []
    for line in text.replace("；", "\n").replace(";", "\n").splitlines():
        line = line.strip()
        if not line or ":" not in line and "：" not in line:
            continue
        name, caps = (line.split(":", 1) if ":" in line else line.split("：", 1))
        cap_list = [c.strip().lower() for c in caps.replace("，", ",").split(",") if c.strip()]
        out.append((name.strip(), cap_list))
    return out


def main():
    ap = argparse.ArgumentParser(description="Agent 工具清单权限风险打分：每行一个 `工具名: 能力1,能力2`（shell/write/network/transfer…）",
                                 epilog="示例: agent_tool_risk.py --tools \"shell: exec\" --json")
    ap.add_argument("--tools", required=True, help="工具清单文本（每行 `名称: 能力1,能力2`）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    tools = parse_tools(a.tools)
    if not tools:
        msg = "没解析出工具：每行写 `名称: 能力1,能力2`（能力见 shell/exec/write_file/network/delete/transfer/admin/db/read_file…）"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    scored = []
    for name, caps in tools:
        s = sum(WEIGHTS.get(c, 6) for c in caps)
        scored.append({"tool": name, "caps": caps, "score": min(100, s), "unknown": [c for c in caps if c not in WEIGHTS]})
    total = min(100, sum(t["score"] for t in scored))
    level = "low" if total < 25 else ("medium" if total < 60 else "high")
    advice = []
    if any("exec" in t["caps"] or "shell" in t["caps"] for t in scored):
        advice.append("有命令执行类工具：必须人工确认 + 白名单命令 + 沙箱运行")
    if any("transfer" in t["caps"] or "payment" in t["caps"] for t in scored):
        advice.append("有资金/转账类工具：双人审批 + 金额上限 + 完整审计日志")
    if any("delete" in t["caps"] for t in scored):
        advice.append("有删除类工具：软删除/回收站 + 二次确认")
    if any("network" in t["caps"] or "http" in t["caps"] for t in scored):
        advice.append("有联网工具：域名白名单 + 禁止带出密钥；防 SSRF")
    if any("write_file" in t["caps"] or "write" in t["caps"] for t in scored):
        advice.append("有写文件工具：限定工作目录 + 禁止覆盖系统文件")
    if not advice:
        advice.append("大多是只读工具：保持最小权限，工具输出仍按不可信内容处理")
    lines = ["[工具数] %d 个；综合风险分 %d / 100（%s）" % (len(scored), total, {"low": "低", "medium": "中", "high": "高"}[level])]
    for t in scored:
        lines.append("  %-16s %2d 分  %s%s" % (t["tool"], t["score"], ",".join(t["caps"]) or "-",
                                              "（未知能力按 6 分计：" + ",".join(t["unknown"]) + "）" if t["unknown"] else ""))
    lines.append("[护栏建议]")
    for ad in advice:
        lines.append("  · " + ad)
    payload = {"ok": True, "total_score": total, "level": level, "tools": scored, "advice": advice}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())