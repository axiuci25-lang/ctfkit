#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""git_recover.py — 从 .git 目录的松散对象里恢复提交/文件/blob 中的 flag（CTFkit · 取证 forensics 原创 · 第 16 轮）

取证题常给一个 .git（可能被删了文件/切了分支/藏了 dangling commit）：不用 git 命令，直接 zlib 解压 .git/objects/xx/yyyy…，
读对象头（commit/tree/blob/tag + 长度），输出：各类型对象计数、commit 摘要消息、blob 文本预览与 flag 形态串、
.git/logs/HEAD reflog 行、HEAD/packed-refs 内容。

用法示例：
    python scripts/forensics/git_recover.py --dir project/
    python scripts/forensics/git_recover.py --git-dir project/.git --json
"""
import argparse
import json
import os
import re
import sys
import zlib

FLAG_RE = re.compile(r"(?:flag|ctf|nctf|nssctf|iscc)\{[^}\r\n]{1,200}\}", re.I)


def find_git_dir(path):
    if os.path.isdir(os.path.join(path, "objects")):
        return path
    cand = os.path.join(path, ".git")
    if os.path.isdir(cand):
        return cand
    return None


def main():
    ap = argparse.ArgumentParser(description="从 .git 松散对象恢复 commit/blob 内容与 flag（zlib 解压 objects/xx/yyyy）",
                                 epilog="示例: git_recover.py --dir project --json")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--dir", help="项目目录（含 .git/）或 .git 目录本身")
    g.add_argument("--git-dir", help=".git 目录路径")
    ap.add_argument("--max", type=int, default=20, help="每类最多列几条（默认 20）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    base = a.git_dir or a.dir
    if not os.path.isdir(base):
        return fail("目录不存在: %s" % base, 2)
    git_dir = find_git_dir(base)
    if not git_dir:
        return fail("没找到 .git 目录（%s 下没有 .git/ 或 objects/）" % base, 2)
    obj_root = os.path.join(git_dir, "objects")
    by_type, commits, blobs, flagged, errors = {}, [], [], [], 0
    for d in sorted(os.listdir(obj_root)):
        if len(d) != 2:
            continue  # 跳过 pack/ info/
        dd = os.path.join(obj_root, d)
        if not os.path.isdir(dd):
            continue
        for fn in sorted(os.listdir(dd)):
            if len(fn) != 38:
                continue
            p = os.path.join(dd, fn)
            try:
                raw = zlib.decompress(open(p, "rb").read())
            except Exception:
                errors += 1
                continue
            nul = raw.find(b"\x00")
            if nul < 0:
                errors += 1
                continue
            header = raw[:nul].decode("latin-1", "replace")
            parts = header.split(" ")
            otype = parts[0] if parts else "?"
            body = raw[nul + 1:]
            by_type[otype] = by_type.get(otype, 0) + 1
            h = d + fn
            if otype == "commit":
                text = body.decode("utf-8", "replace")
                msg = text.split("\n\n", 1)[1].strip().splitlines()[0] if "\n\n" in text else ""
                commits.append({"hash": h, "message": msg[:120], "size": len(body)})
            elif otype == "blob":
                txt = body[:400].decode("utf-8", "replace")
                for m in FLAG_RE.finditer(body.decode("utf-8", "replace")):
                    flagged.append({"hash": h, "flag": m.group(0), "size": len(body)})
                blobs.append({"hash": h, "size": len(body),
                              "preview": "".join(c if 32 <= ord(c) < 127 or c in "\n\t" else "." for c in txt)[:120].replace("\n", " ")})
            elif otype == "tree":
                for m in FLAG_RE.finditer(body.decode("utf-8", "replace")):
                    flagged.append({"hash": h, "flag": m.group(0), "size": len(body)})
    reflog = []
    rl = os.path.join(git_dir, "logs", "HEAD")
    if os.path.isfile(rl):
        try:
            reflog = [ln.strip()[:200] for ln in open(rl, encoding="utf-8", errors="replace").read().splitlines() if ln.strip()][-20:]
        except OSError:
            pass
    refs = {}
    for rel in ("HEAD", "packed-refs"):
        fp = os.path.join(git_dir, rel)
        if os.path.isfile(fp):
            try:
                refs[rel] = open(fp, encoding="utf-8", errors="replace").read().strip()[:400]
            except OSError:
                pass
    log = ["[git 恢复] %s | 对象: %s | commit %d | blob %d | flag 命中 %d | 解压失败 %d" % (
        git_dir, by_type or "无", len(commits), len(blobs), len(flagged), errors)]
    for c in commits[:a.max]:
        log.append("  [commit] %s  %s" % (c["hash"][:10], c["message"]))
    for b in blobs[:a.max]:
        log.append("  [blob]   %s %5dB  %s" % (b["hash"][:10], b["size"], b["preview"][:80]))
    for t in flagged[:a.max]:
        log.append("  [flag]   %s  %s" % (t["hash"][:10], t["flag"]))
    for r in reflog[:10]:
        log.append("  [reflog] %s" % r[:140])
    for k, v in refs.items():
        log.append("  [%s] %s" % (k, v.replace("\n", " | ")[:140]))
    if not by_type:
        log.append("  （objects/ 下没有可解压的松散对象；可能被 gc 打包进 pack 文件了，可用 git fsck/unpack 再分析）")
    payload = {"ok": True, "git_dir": git_dir, "by_type": by_type, "commits": commits[:a.max], "blobs": blobs[:a.max],
               "flags": flagged[:a.max], "reflog": reflog, "refs": refs, "errors": errors}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())