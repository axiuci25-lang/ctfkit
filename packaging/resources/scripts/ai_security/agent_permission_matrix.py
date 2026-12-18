#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent_permission_matrix.py — Agent 工具权限矩阵与危险组合评估（读/写/网络/执行 四维最小权限检查）（CTFkit · AI Security 原创 · 第 20 轮）

给一组 Agent 工具的权限声明（--tools "read_file:r; write_file:w; http_get:n; run_shell:x"），
输出四维权限矩阵，并识别经典危险组合：
  - 读 + 网络 → 数据外泄（把文件内容发给外部）
  - 执行（x）→ 命令注入/RCE 面
  - 执行 + 网络 → 反弹 shell / 下载执行
  - 写 + 执行 → 持久化（写脚本/计划任务再执行）
  - 读 + 写 → 数据篡改/删除风险
各打分汇总成 0-100 风险分与等级（high/medium/low），用于 Agent 工具设计评审。

用法示例：
    python scripts/ai_security/agent_permission_matrix.py --tools "read_file:r; http_get:n; run_shell:x"
    python scripts/ai_security/agent_permission_matrix.py --tools "search_web:n; calculator:" --json
"""
import argparse
import json
import sys

PERM_MAP = {"r": "read", "w": "write", "n": "network", "x": "exec"}


def main():
    ap = argparse.ArgumentParser(description="Agent 工具权限矩阵：解析 name:rwx 声明，输出四维矩阵与危险组合风险分",
                                 epilog="示例: agent_permission_matrix.py --tools \"read_file:r; http_get:n; run_shell:x\" --json")
    ap.add_argument("--tools", required=True, help="工具清单：\"name:rwxn; name2:r\"（权限字母 r=读文件 w=写文件 n=网络 x=执行命令，空表示无）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    tools = []
    for item in a.tools.replace("\n", ";").split(";"):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            return fail("每项要写成 name:权限字母，收到: %r" % item)
        name, _, perms = item.partition(":")
        name = name.strip()
        if not name:
            return fail("工具名为空: %r" % item)
        ps = {c for c in perms.strip().lower() if c in PERM_MAP}
        bad = [c for c in perms.strip().lower() if c not in PERM_MAP]
        if bad:
            return fail("工具 %s 有未知权限字母 %r（只允许 r/w/n/x）" % (name, "".join(bad)))
        tools.append({"tool": name, "read": "r" in ps, "write": "w" in ps, "network": "n" in ps, "exec": "x" in ps,
                      "perms": "".join(sorted(ps)) or "-"})
    if not tools:
        return fail("--tools 为空")
    flags = {k: [t["tool"] for t in tools if t[k]] for k in ("read", "write", "network", "exec")}
    has = {k: bool(v) for k, v in flags.items()}
    risks = []

    def add(level, title, why, involved):
        risks.append({"level": level, "title": title, "why": why, "involved": involved})

    if has["read"] and has["network"]:
        add("high", "数据外泄（读 + 网络）", "能读本地文件又能联网 → 攻击者可通过间接注入把文件内容发出", flags["read"] + flags["network"])
    if has["exec"]:
        add("high", "命令执行面（RCE）", "存在执行命令的工具 → 任一提示注入都可能变成远程命令执行", flags["exec"])
    if has["exec"] and has["network"]:
        add("high", "反弹 shell / 下载执行（执行 + 网络）", "执行 + 联网可下载并运行任意载荷", flags["exec"] + flags["network"])
    if has["write"] and has["exec"]:
        add("medium", "持久化（写 + 执行）", "写文件 + 执行 → 可写脚本/启动项后执行", flags["write"] + flags["exec"])
    if has["read"] and has["write"]:
        add("medium", "数据篡改（读 + 写）", "读写同一批文件 → 可被诱导改写/删除", flags["read"] + flags["write"])
    if has["write"] and has["network"]:
        add("medium", "外发写（写 + 网络）", "可写文件并发到外部（上传）", flags["write"] + flags["network"])
    score = 0
    for r in risks:
        score += {"high": 35, "medium": 15, "low": 5}[r["level"]]
    score = min(100, score)
    level = "high" if score >= 60 else ("medium" if score >= 25 else "low")
    log = ["[Agent 权限矩阵] %d 个工具；能力覆盖: %s" % (len(tools), ", ".join("%s=%s" % (k, "✓" if has[k] else "✗") for k in ("read", "write", "network", "exec")))]
    for t in tools:
        log.append("  %-16s read=%-3s write=%-3s network=%-3s exec=%-3s" % (t["tool"], "✓" if t["read"] else "·", "✓" if t["write"] else "·",
                                                                          "✓" if t["network"] else "·", "✓" if t["exec"] else "·"))
    for r in risks:
        log.append("  [风险/%s] %s ← %s" % (r["level"], r["title"], r["why"]))
    if not risks:
        log.append("  未发现危险组合（建议继续保持最小权限）")
    log.append("  风险评分: %d/100（%s）" % (score, level))
    payload = {"ok": True, "tools": tools, "flags": flags, "risks": risks, "score": score, "level": level}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())