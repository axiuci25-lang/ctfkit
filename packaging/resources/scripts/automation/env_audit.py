#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""env_audit.py — 本机环境体检（CTFkit · automation · 运维/自愈 · v1.10.0）

检查操作系统 / Python / 常用命令行工具（python/git/java/node/curl/pip）/ 代理环境变量 /
当前目录磁盘剩余空间，输出可直接贴进排障工单的体检表。只读，不联网，不修改任何配置。

用法：
    python scripts/automation/env_audit.py
    python scripts/automation/env_audit.py --json
"""
import argparse
import os
import platform
import shutil
import sys

import _ops_common as C

COMMANDS = ["python", "python3", "pip", "pip3", "git", "java", "javac", "node", "npm", "curl", "wget", "docker"]


def audit():
    checks = []
    py_ok = sys.version_info >= (3, 8)
    checks.append({"name": "python", "ok": py_ok, "detail": platform.python_version()})
    cmds = {}
    for name in COMMANDS:
        p = shutil.which(name)
        cmds[name] = p
    checks.append({"name": "commands", "ok": bool(cmds.get("python") or cmds.get("python3")),
                   "detail": "found %d/%d" % (sum(1 for v in cmds.values() if v), len(COMMANDS))})
    proxies = {k: bool(os.environ.get(k)) for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                                                    "http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    disk = None
    warnings = []
    try:
        usage = shutil.disk_usage(os.getcwd())
        disk = {"path": os.getcwd(), "total": usage.total, "free": usage.free, "used": usage.used,
                "free_pct": round(usage.free * 100.0 / usage.total, 1) if usage.total else 0.0}
        checks.append({"name": "disk", "ok": disk["free_pct"] >= 5.0, "detail": "free %s (%.1f%%)" % (C.human_size(usage.free), disk["free_pct"])})
        if disk["free_pct"] < 5.0:
            warnings.append("当前磁盘剩余空间不足 5%，建议先清理")
        if disk["free_pct"] < 10.0:
            warnings.append("当前磁盘剩余空间低于 10%")
    except OSError as e:
        checks.append({"name": "disk", "ok": False, "detail": str(e)})
        warnings.append("无法读取磁盘空间：" + str(e))
    if not py_ok:
        warnings.append("Python 版本低于 3.8，部分脚本可能无法运行")
    if not (cmds.get("python") or cmds.get("python3")):
        warnings.append("PATH 里没有 python/python3，请检查 Python 安装")
    if not cmds.get("git"):
        warnings.append("未发现 git：不影响纯脚本使用，但无法用 --since-git 校验与版本管理")
    if any(proxies.values()):
        warnings.append("检测到代理环境变量（只记录是否存在，不输出具体值）")
    return {
        "ok": True,
        "os": platform.system(), "release": platform.release(), "machine": platform.machine(),
        "python": platform.python_version(), "executable": sys.executable, "cwd": os.getcwd(),
        "commands": cmds, "proxies_present": proxies, "disk": disk,
        "checks": checks, "warnings": warnings,
    }


def main():
    ap = argparse.ArgumentParser(description="本机环境体检：OS / Python / 常用命令 / 代理 / 磁盘（只读不联网）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()
    r = audit()
    if a.json:
        C.json_print(r)
        return 0
    print("[环境体检] %s %s (%s) · Python %s" % (r["os"], r["release"], r["machine"], r["python"]))
    print("  Python 可执行文件：%s" % r["executable"])
    print("  当前目录：%s" % r["cwd"])
    found = [k for k, v in r["commands"].items() if v]
    missing = [k for k, v in r["commands"].items() if not v]
    print("  已发现命令：%s" % (", ".join(found) or "无"))
    print("  未发现命令：%s" % (", ".join(missing) or "无"))
    if r["disk"]:
        print("  磁盘：剩余 %s / 共 %s（%.1f%%）" % (C.human_size(r["disk"]["free"]), C.human_size(r["disk"]["total"]), r["disk"]["free_pct"]))
    for w in r["warnings"]:
        print("  ⚠ " + w)
    print("检查项 %d 条，警告 %d 条" % (len(r["checks"]), len(r["warnings"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())