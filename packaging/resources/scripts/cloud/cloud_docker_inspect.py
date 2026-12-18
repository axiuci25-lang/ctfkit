#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_docker_inspect.py — Docker 镜像 / OCI 布局 tar 体检：层与大小、配置 Env/Cmd/User、构建历史可疑命令、敏感环境变量（CTFkit · Cloud 原创 · 第 23 轮）

输入 `docker save` 的 tar（含 manifest.json + config json + 各层 layer.tar）或 OCI image layout tar（含 index.json + blobs/sha256/…）：
  解析出 repo_tags、层列表（大小）、config（Env / Cmd / Entrypoint / User）、history（created_by 构建命令）。
  findings：user_root（User 为空或 root/0 → 高）；sensitive_env（环境变量名含 TOKEN/SECRET/PASSWORD/KEY/API/CREDENTIAL 且明文 → 中，
  值里出现 AKIA… / flag{…} → 高）；history_suspicious（curl|wget 管道 sh、chmod 777、ADD http、export …KEY、base64 -d、nc 反弹等 → 中）。

用法示例：
    python scripts/cloud/cloud_docker_inspect.py --file image.tar --json
"""
import argparse
import io
import json
import os
import re
import sys
import tarfile

SENS_ENV = re.compile(r"TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL|PRIVATE[_-]?KEY", re.I)
SECRET_VAL = re.compile(r"AKIA[0-9A-Z]{16}|(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)
HIST_SUS = re.compile(r"curl[^\n|]*\|\s*(ba)?sh|wget[^\n|]*\|\s*(ba)?sh|chmod\s+777|ADD\s+https?://|base64\s+(-d|--decode)|nc\s+-e|/dev/tcp/|export\s+\w*(KEY|TOKEN|SECRET)", re.I)


def load_json_bytes(b: bytes):
    return json.loads(b.decode("utf-8-sig", "replace"))


def main():
    ap = argparse.ArgumentParser(description="Docker/OCI 镜像 tar 体检：层清单 / Env·Cmd·User / 构建历史可疑命令 / 明文敏感环境变量",
                                 epilog="示例: cloud_docker_inspect.py --file image.tar --json")
    ap.add_argument("--file", required=True, help="docker save 或 OCI layout 的 tar 文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    try:
        tf = tarfile.open(a.file, "r:*")
    except tarfile.TarError as e:
        return fail("不是 tar 文件: %s" % e)
    fmt, repo_tags, layers, cfg, history = "unknown", [], [], {}, []
    try:
        names = {m.name.lstrip("./"): m for m in tf.getmembers() if m.isfile()}
        if "manifest.json" in names:
            fmt = "docker-save"
            man = load_json_bytes(tf.extractfile(names["manifest.json"]).read())
            man0 = man[0] if isinstance(man, list) and man else {}
            repo_tags = man0.get("RepoTags") or []
            cfg_name = str(man0.get("Config", "")).lstrip("./")
            for i, lname in enumerate(man0.get("Layers") or []):
                m = names.get(str(lname).lstrip("./"))
                layers.append({"index": i, "path": lname, "size": m.size if m else 0})
            if cfg_name in names:
                cfg = load_json_bytes(tf.extractfile(names[cfg_name]).read())
        elif "index.json" in names:
            fmt = "oci"
            idx = load_json_bytes(tf.extractfile(names["index.json"]).read())
            descs = (idx.get("manifests") or [])
            if descs:
                mdig = str(descs[0].get("digest", "")).replace("sha256:", "")
                mname = "blobs/sha256/" + mdig
                if mname in names:
                    manifest = load_json_bytes(tf.extractfile(names[mname]).read())
                    ref = (manifest.get("annotations") or {}).get("org.opencontainers.image.ref.name") or (descs[0].get("annotations") or {}).get("org.opencontainers.image.ref.name") or ""
                    repo_tags = [str(ref)] if ref else []
                    cdig = str((manifest.get("config") or {}).get("digest", "")).replace("sha256:", "")
                    cname = "blobs/sha256/" + cdig
                    if cname in names:
                        cfg = load_json_bytes(tf.extractfile(names[cname]).read())
                    for i, l in enumerate(manifest.get("layers") or []):
                        ld = str(l.get("digest", "")).replace("sha256:", "")
                        ln = "blobs/sha256/" + ld
                        layers.append({"index": i, "digest": l.get("digest"), "size": l.get("size", names[ln].size if ln in names else 0)})
        else:
            return fail("tar 里既没有 manifest.json（docker save）也没有 index.json（OCI layout）")
    except Exception as e:
        return fail("解析失败: %s" % e)
    finally:
        tf.close()
    c = cfg.get("config") or {}
    env = [str(x) for x in (c.get("Env") or [])]
    user = str(c.get("User", "") or "")
    cmd = c.get("Cmd") or []
    entry = c.get("Entrypoint") or []
    for h in cfg.get("history") or []:
        cb = str(h.get("created_by", "")).strip()
        if cb and not h.get("empty_layer"):
            history.append(cb)
        elif cb.startswith(("RUN", "ADD", "COPY", "CMD", "ENV", "EXPOSE", "WORKDIR", "USER")):
            history.append(cb)
    findings = []
    if user.strip().lower() in ("", "root", "0", "0:0"):
        findings.append({"rule": "user_root", "severity": "high", "detail": "镜像默认以 root 运行（User=%r）" % user})
    sens_env = []
    for e in env:
        if "=" not in e:
            continue
        k, v = e.split("=", 1)
        if SENS_ENV.search(k) and v:
            sens_env.append({"name": k, "masked": (v[:3] + "…" + v[-2:]) if len(v) > 8 else "…"})
            sev = "high" if SECRET_VAL.search(v) else "medium"
            findings.append({"rule": "sensitive_env", "severity": sev, "detail": "环境变量 %s 明文写入镜像（%s）" % (k, sens_env[-1]["masked"])})
    for i, h in enumerate(history):
        if HIST_SUS.search(h):
            findings.append({"rule": "history_suspicious", "severity": "medium", "detail": "构建历史 #%d 可疑命令: %s" % (i, h[:140])})
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("high", "medium")}
    log = ["[Docker 镜像体检] 格式=%s tags=%s 层数=%d 层总大小=%.1f KiB" % (fmt, ",".join(repo_tags) or "-", len(layers), sum(l["size"] for l in layers) / 1024.0)]
    log.append("  User=%r Cmd=%s Entrypoint=%s" % (user or "(默认 root)", cmd, entry))
    log.append("  Env(%d): %s" % (len(env), ", ".join(x.split("=", 1)[0] for x in env[:12])))
    for f_ in findings[:30]:
        log.append("  [%s] %-18s %s" % (f_["severity"], f_["rule"], f_["detail"]))
    if not findings:
        log.append("  未发现明显问题")
    out = {"ok": True, "format": fmt, "repo_tags": repo_tags, "layer_count": len(layers), "layers": layers,
           "total_layer_size": sum(l["size"] for l in layers), "user": user, "cmd": cmd, "entrypoint": entry,
           "env": env, "history": history[:100], "sensitive_env": sens_env, "finding_count": len(findings),
           "counts": counts, "findings": findings}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())