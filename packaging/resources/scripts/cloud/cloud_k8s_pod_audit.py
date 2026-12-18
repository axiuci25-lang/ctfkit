#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_k8s_pod_audit.py — Kubernetes Pod / Deployment 安全体检：privileged·hostPath·hostNetwork·capabilities·明文环境变量·镜像 tag（CTFkit · Cloud 原创 · 第 23 轮）

输入 JSON（kubectl get pod/deployment -o json：单个对象、对象数组或 List；自动从 Deployment/StatefulSet/DaemonSet/Job 的 spec.template.spec 取 PodSpec）。
逐个容器（含 initContainers / ephemeralContainers）检查：
  privileged（critical）；hostPID / hostNetwork / hostIPC（high）；hostPath 卷挂载（/var/run/docker.sock 或 / 或 /etc → critical，其余 high）；
  capabilities.add 含 SYS_ADMIN / NET_ADMIN / SYS_PTRACE / ALL（high）；runAsUser=0（medium）；
  allowPrivilegeEscalation=true（medium）；明文 env（名字形如 TOKEN/SECRET/PASSWORD/KEY/CREDENTIAL 且写死 value → medium）；
  readOnlyRootFilesystem 未开（low）；seccomp 未设（low）；镜像用 :latest 或无 tag（low）；hostPort（low）。
输出 findings[{workload, kind, container, rule, severity, detail}]、counts{severity}、verdict。

用法示例：
    python scripts/cloud/cloud_k8s_pod_audit.py --file pod.json --json
"""
import argparse
import json
import os
import re
import sys

SENS_ENV = re.compile(r"TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL|PRIVATE[_-]?KEY", re.I)
DANGER_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "ALL"}


def as_list(v):
    return v if isinstance(v, list) else ([] if v is None else [v])


def main():
    ap = argparse.ArgumentParser(description="K8s Pod/Deployment 安全体检：privileged/hostPath/hostNetwork/capabilities/明文 env/镜像 tag",
                                 epilog="示例: cloud_k8s_pod_audit.py --file pod.json --json")
    ap.add_argument("--file", required=True, help="kubectl -o json 输出（Pod/Deployment/… 或 List）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    try:
        with open(a.file, "rb") as f:
            doc = json.loads(f.read().decode("utf-8-sig"))
    except Exception as e:
        return fail("JSON 解析失败: %s" % e)
    if isinstance(doc, dict) and doc.get("kind") == "List":
        items = doc.get("items", [])
    elif isinstance(doc, list):
        items = doc
    else:
        items = [doc]
    findings, workloads = [], []
    for it in items:
        if not isinstance(it, dict):
            continue
        kind = it.get("kind", "Pod")
        meta = it.get("metadata") or {}
        name = meta.get("name", "?")
        spec = it.get("spec") or {}
        if kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"):
            tpl = spec.get("template") or {}
            spec = (tpl.get("spec") or {}) if kind != "CronJob" else ((((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {})
        if not isinstance(spec, dict) or "containers" not in spec:
            continue
        workloads.append(name)
        pod_sec = spec.get("securityContext") or {}

        def add(container, rule, sev, detail):
            findings.append({"workload": name, "kind": kind, "container": container, "rule": rule, "severity": sev, "detail": detail})

        if spec.get("hostPID"):
            add("-", "hostPID", "high", "hostPID=true：容器能看到宿主机进程")
        if spec.get("hostNetwork"):
            add("-", "hostNetwork", "high", "hostNetwork=true：共享宿主机网络栈")
        if spec.get("hostIPC"):
            add("-", "hostIPC", "high", "hostIPC=true：共享宿主机 IPC")
        for v in spec.get("volumes") or []:
            hp = v.get("hostPath") if isinstance(v, dict) else None
            if hp:
                p = str(hp.get("path", ""))
                sev = "critical" if (p in ("/", "/etc", "/var/run/docker.sock", "/var/run/containerd/containerd.sock") or p.startswith("/var/run/docker")) else "high"
                add("-", "hostPath", sev, "hostPath 卷 %s 挂载宿主机路径 %s" % (v.get("name", "?"), p))
        for c in (spec.get("containers") or []) + (spec.get("initContainers") or []) + (spec.get("ephemeralContainers") or []):
            if not isinstance(c, dict):
                continue
            cn = c.get("name", "?")
            sec = c.get("securityContext") or {}
            if sec.get("privileged") is True:
                add(cn, "privileged", "critical", "privileged=true：几乎等同宿主机 root")
            caps = ((sec.get("capabilities") or {}).get("add") or [])
            bad = [x for x in caps if str(x).upper() in DANGER_CAPS]
            if bad:
                add(cn, "capabilities", "high", "capabilities.add 含危险能力: %s" % ", ".join(bad))
            ru = sec.get("runAsUser", pod_sec.get("runAsUser"))
            if ru == 0:
                add(cn, "run_as_root", "medium", "runAsUser=0（root 运行）")
            if sec.get("allowPrivilegeEscalation") is True:
                add(cn, "allow_privilege_escalation", "medium", "allowPrivilegeEscalation=true（可提权，如 setuid）")
            if sec.get("readOnlyRootFilesystem") is not True:
                add(cn, "rw_rootfs", "low", "readOnlyRootFilesystem 未开启（根文件系统可写）")
            if not (sec.get("seccompProfile") or pod_sec.get("seccompProfile")):
                add(cn, "no_seccomp", "low", "未配置 seccompProfile")
            img = str(c.get("image", ""))
            if img:
                last = img.rsplit("/", 1)[-1]
                if ":" not in last or last.endswith(":latest"):
                    add(cn, "image_latest", "low", "镜像 %s 未固定版本（:latest 或无 tag）" % img)
            for p in c.get("ports") or []:
                if isinstance(p, dict) and p.get("hostPort"):
                    add(cn, "host_port", "low", "hostPort=%s 绑定宿主机端口" % p.get("hostPort"))
            for e in c.get("env") or []:
                if not isinstance(e, dict):
                    continue
                en = str(e.get("name", ""))
                if SENS_ENV.search(en) and "value" in e and e.get("value") not in (None, ""):
                    v = str(e.get("value"))
                    masked = (v[:3] + "…" + v[-2:]) if len(v) > 8 else "…"
                    add(cn, "plaintext_env", "medium", "环境变量 %s 明文写死（%s），改用 Secret + valueFrom" % (en, masked))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    verdict = "critical" if counts["critical"] else ("high" if counts["high"] else ("medium" if counts["medium"] else ("low" if counts["low"] else "clean")))
    log = ["[K8s Pod 体检] %d 个工作负载，%d 条发现（critical %d / high %d / medium %d / low %d）" % (len(workloads), len(findings), counts["critical"], counts["high"], counts["medium"], counts["low"])]
    for f_ in findings[:40]:
        log.append("  [%s] %-24s %s/%s  %s" % (f_["severity"], f_["rule"], f_["workload"], f_["container"], f_["detail"]))
    if not findings:
        log.append("  未发现问题（基线较好）")
    out = {"ok": True, "workload_count": len(workloads), "workloads": workloads, "finding_count": len(findings),
           "counts": counts, "verdict": verdict, "findings": findings[:300]}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())