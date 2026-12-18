#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""model_manifest_diff.py — 模型文件清单漂移对比（CTFkit · ai_security 原创）

对比两份模型产物清单（before / after JSON）：文件新增/删除/哈希变化、license / base_model /
version 等元数据变化，给漂移评分与审计结论（模型供应链投毒/替换排查）。
"""
import argparse
import json
import os
import sys


def load_manifest(path):
    if not os.path.isfile(path):
        raise ValueError("文件不存在: %s" % path)
    try:
        data = json.load(open(path, "r", encoding="utf-8"))
    except Exception as e:
        raise ValueError("%s 不是合法 JSON: %s" % (os.path.basename(path), e))
    if not isinstance(data, dict):
        raise ValueError("清单必须是 JSON 对象")
    meta = {}
    for k in ("name", "version", "license", "base_model", "model", "architecture", "quantization", "author"):
        if k in data:
            meta[k] = data[k]
    files = {}
    raw_files = data.get("files")
    if isinstance(raw_files, dict):
        for k, v in raw_files.items():
            if isinstance(v, dict):
                files[str(k)] = {"sha256": str(v.get("sha256", "")).lower(), "size": v.get("size")}
            else:
                files[str(k)] = {"sha256": str(v).lower(), "size": None}
    elif isinstance(raw_files, list):
        for item in raw_files:
            if not isinstance(item, dict):
                continue
            p = item.get("path") or item.get("name")
            if p:
                files[str(p)] = {"sha256": str(item.get("sha256", "")).lower(), "size": item.get("size")}
    else:
        # 允许顶层直接是 {path: sha256} 或 {path: {sha256,size}}
        for k, v in data.items():
            if k in meta:
                continue
            if isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdefABCDEF" for c in v):
                files[k] = {"sha256": v.lower(), "size": None}
            elif isinstance(v, dict):
                p = v.get("path") or k
                files[k] = {"sha256": str(v.get("sha256", "")).lower(), "size": v.get("size")}
    return meta, files


def diff(before, after):
    bm, bf = load_manifest(before)
    am, af = load_manifest(after)
    added = sorted(set(af) - set(bf))
    removed = sorted(set(bf) - set(af))
    changed = []
    for p in sorted(set(bf) & set(af)):
        bh, ah = bf[p].get("sha256", ""), af[p].get("sha256", "")
        bs, asz = bf[p].get("size"), af[p].get("size")
        if (bh and ah and bh != ah) or (bs is not None and asz is not None and bs != asz):
            changed.append({"path": p, "before_sha256": bh[:16], "after_sha256": ah[:16],
                            "before_size": bs, "after_size": asz})
    meta_changes = []
    for k in sorted(set(bm) | set(am)):
        if bm.get(k) != am.get(k):
            meta_changes.append({"key": k, "before": bm.get(k), "after": am.get(k)})
    findings = []
    counts = {"high": 0, "medium": 0, "low": 0}

    def add(rule, sev, message, fix):
        counts[sev] += 1
        findings.append({"rule": rule, "severity": sev, "message": message, "fix": fix})

    for m in meta_changes:
        if m["key"] in ("license", "base_model", "model", "name", "author"):
            add("drift_metadata_critical", "high", "关键元数据变化：%s (%r → %r)" % (m["key"], m["before"], m["after"]),
                "核对发布来源与签名，确认是否官方变更")
        else:
            add("drift_metadata_changed", "medium", "元数据变化：%s (%r → %r)" % (m["key"], m["before"], m["after"]),
                "记录版本差异并复核发布说明")
    for c in changed:
        add("drift_hash_changed", "high", "文件哈希/大小变化：%s" % c["path"], "重新校验官方哈希或签名")
    for p in added:
        add("drift_file_added", "medium", "新增文件：%s" % p, "确认新增文件用途，警惕夹带")
    for p in removed:
        add("drift_file_removed", "medium", "删除文件：%s" % p, "确认是否被裁剪/替换")
    no_hash = [p for p, v in af.items() if not v.get("sha256")]
    if no_hash:
        add("drift_missing_hash", "medium", "after 清单有 %d 个文件缺 sha256：%s" % (len(no_hash), ", ".join(no_hash[:5])),
            "补齐哈希后再做完整性比对")
    score = counts["high"] * 25 + counts["medium"] * 10 + counts["low"] * 3
    score = min(100, score)
    if counts["high"]:
        verdict = "high"
    elif counts["medium"]:
        verdict = "medium"
    elif not (changed or added or removed or meta_changes):
        verdict = "clean"
    else:
        verdict = "low"
    return {"ok": True, "before_files": len(bf), "after_files": len(af),
            "added_files": added, "removed_files": removed, "changed_files": changed,
            "meta_changes": meta_changes, "unchanged": not (changed or added or removed or meta_changes),
            "finding_count": len(findings), "counts": counts,
            "rules_hit": sorted({f["rule"] for f in findings}), "findings": findings,
            "drift_score": score, "verdict": verdict}


def main():
    ap = argparse.ArgumentParser(description="模型产物清单漂移对比（纯标准库）")
    ap.add_argument("--before", required=True, help="变更前清单 JSON")
    ap.add_argument("--after", required=True, help="变更后清单 JSON")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        r = diff(a.before, a.after)
    except ValueError as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[model_manifest_diff] +%d -%d ~%d meta:%d score=%d verdict=%s" %
              (len(r["added_files"]), len(r["removed_files"]), len(r["changed_files"]), len(r["meta_changes"]), r["drift_score"], r["verdict"]))
        for f in r["findings"]:
            print("  [%s] %s — %s" % (f["severity"], f["rule"], f["message"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)