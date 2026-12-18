#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""model_hash_manifest.py — 模型/数据文件哈希清单：生成 sha256 清单并对比旧清单发现篡改/缺失/新增（CTFkit · AI Security 原创 · 第 20 轮）

模型供应链安全：训练数据、微调权重、导出模型文件被替换/投毒时哈希会变。本工具对 --path（文件或目录，可递归）生成
{path, size, sha256} 清单（相对根目录路径），--out 写盘；--verify 指定旧清单 → 输出 changed / missing / added 列表与 ok 结论。

用法示例：
    python scripts/ai_security/model_hash_manifest.py --path models/ --out model_manifest.json
    python scripts/ai_security/model_hash_manifest.py --path models/ --verify model_manifest.json --json
"""
import argparse
import datetime
import hashlib
import json
import os
import sys


def sha256_file(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def collect(root: str, exts):
    files = []
    if os.path.isfile(root):
        base = os.path.dirname(os.path.abspath(root))
        cand = [os.path.abspath(root)]
    else:
        base = os.path.abspath(root)
        cand = []
        for dp, dns, fns in os.walk(root):
            dns[:] = sorted(d for d in dns if not d.startswith("."))
            for fn in sorted(fns):
                if fn.startswith("."):
                    continue
                cand.append(os.path.join(dp, fn))
    for p in cand:
        if exts and not any(p.lower().endswith(e) for e in exts):
            continue
        rel = os.path.relpath(p, base).replace(os.sep, "/")
        files.append({"path": rel, "size": os.path.getsize(p), "sha256": sha256_file(p)})
    files.sort(key=lambda x: x["path"])
    return files


def main():
    ap = argparse.ArgumentParser(description="模型/数据文件 sha256 清单：生成并对比旧清单（changed/missing/added）",
                                 epilog="示例: model_hash_manifest.py --path models/ --out manifest.json --json")
    ap.add_argument("--path", required=True, help="文件或目录")
    ap.add_argument("--ext", default="", help="可选：只看这些扩展名（逗号分隔，如 .safetensors,.bin,.pt）")
    ap.add_argument("--out", default="", help="可选：把清单写到这个 JSON 文件")
    ap.add_argument("--verify", default="", help="可选：旧清单 JSON 路径，做对比")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.exists(a.path):
        return fail("路径不存在: %s" % a.path)
    exts = [e.strip().lower() for e in a.ext.split(",") if e.strip()]
    files = collect(a.path, exts)
    if not files:
        return fail("没收集到任何文件（目录为空或 --ext 过滤后为空）")
    manifest = {"generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "root": os.path.abspath(a.path), "count": len(files),
                "total_bytes": sum(f["size"] for f in files), "files": files}
    verify = None
    if a.verify:
        if not os.path.isfile(a.verify):
            return fail("旧清单不存在: %s" % a.verify)
        try:
            with open(a.verify, encoding="utf-8") as f:
                old = json.load(f)
            old_map = {x["path"]: x for x in old.get("files", [])}
        except Exception as e:
            return fail("旧清单解析失败: %s" % e)
        cur_map = {x["path"]: x for x in files}
        changed = [p for p in sorted(cur_map) if p in old_map and (cur_map[p]["sha256"] != old_map[p]["sha256"] or cur_map[p]["size"] != old_map[p]["size"])]
        missing = [p for p in sorted(old_map) if p not in cur_map]
        added = [p for p in sorted(cur_map) if p not in old_map]
        verify = {"ok": not changed and not missing and not added, "changed": changed, "missing": missing, "added": added}
    if a.out:
        try:
            with open(a.out, "w", encoding="utf-8") as f:
                json.dump(manifest, f, ensure_ascii=False, indent=1)
        except OSError as e:
            return fail("写清单失败: %s" % e, 1)
    log = ["[模型哈希清单] %d 个文件，总计 %d 字节" % (len(files), manifest["total_bytes"])]
    for f in files[:20]:
        log.append("  %s  %10d  %s" % (f["sha256"][:16] + "…", f["size"], f["path"]))
    if len(files) > 20:
        log.append("  …（其余 %d 个见 --out 清单）" % (len(files) - 20))
    if verify is not None:
        log.append("  对比旧清单: %s（changed=%d missing=%d added=%d）" % ("一致 ✓" if verify["ok"] else "不一致 ✗", len(verify["changed"]), len(verify["missing"]), len(verify["added"])))
        for k in ("changed", "missing", "added"):
            if verify[k]:
                log.append("    %s: %s" % (k, ", ".join(verify[k])))
    payload = {"ok": True, "count": len(files), "total_bytes": manifest["total_bytes"], "files": files, "verify": verify, "wrote": a.out or None}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())