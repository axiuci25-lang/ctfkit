#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hash_crack.py — 本地字典哈希爆破：md5 / sha1 / sha256 / sha512（自动按长度识别算法）（CTFkit · 密码学原创 · 第 20 轮）

拿到哈希先看长度定算法（32=md5、40=sha1、64=sha256、128=sha512），然后拿候选词（--wordlist 逗号分隔或 --file 每行一个）
现场算一遍比对。不传候选词时默认自动使用内置弱口令字典 scripts/dicts/passwords.txt（--no-builtin 可关闭）；
小字典秒出；大字典建议用 hashcat，本工具用于 CTF 里常见几十~几千词的场景。

用法示例：
    python scripts/crypto/hash_crack.py --hash 5f4dcc3b5aa765d61d8327deb882cf99
    python scripts/crypto/hash_crack.py --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist 123456,password,admin
    python scripts/crypto/hash_crack.py --hash <hash> --file wordlist.txt --algo sha256 --json
    python scripts/crypto/hash_crack.py --hash <hash> --no-builtin   # 禁用内置字典（此时必须给词表）
"""
import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _dicts

ALGOS = {"md5": (32, hashlib.md5), "sha1": (40, hashlib.sha1), "sha256": (64, hashlib.sha256), "sha512": (128, hashlib.sha512)}


def main():
    ap = argparse.ArgumentParser(description="本地字典哈希爆破（md5 / sha1 / sha256 / sha512，自动按长度识别算法）",
                                 epilog="示例: hash_crack.py --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist 123456,password --json")
    ap.add_argument("--hash", required=True, help="目标哈希（hex，忽略大小写）")
    ap.add_argument("--algo", default="auto", choices=["auto", "md5", "sha1", "sha256", "sha512"])
    ap.add_argument("--wordlist", default="", help="自定义候选词，逗号分隔：123456,password,admin（优先于内置字典）")
    ap.add_argument("--file", default="", help="自定义字典文件（每行一个候选词；优先于内置字典）")
    ap.add_argument("--no-builtin", action="store_true", help="禁用内置弱口令字典（此时必须给 --wordlist 或 --file）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    target = a.hash.strip().lower()
    if not target or any(c not in "0123456789abcdef" for c in target):
        return fail("--hash 要是十六进制字符串")
    algo = a.algo
    if algo == "auto":
        cands = [k for k, (ln, _) in ALGOS.items() if ln == len(target)]
        if not cands:
            return fail("长度 %d 不对应 md5/sha1/sha256/sha512，请用 --algo 指定" % len(target))
        algo = cands[0]
    elif len(target) != ALGOS[algo][0]:
        return fail("--algo %s 的哈希应为 %d 个 hex，收到 %d 个" % (algo, ALGOS[algo][0], len(target)))
    words = []
    if a.wordlist:
        words += [w.strip() for w in a.wordlist.split(",") if w.strip()]
    if a.file:
        if not os.path.isfile(a.file):
            return fail("字典文件不存在: %s" % a.file)
        with open(a.file, "rb") as f:
            words += [ln.strip() for ln in f.read().decode("utf-8", "replace").splitlines() if ln.strip()]
    dict_source = "custom" if words else "none"
    if not words:
        if a.no_builtin:
            return fail("没给候选词：用 --wordlist 或 --file（已禁用内置字典）", 2)
        words = _dicts.load_passwords()
        dict_source = "builtin" if words else "none"
        if not words:
            return fail("内置弱口令字典为空或缺失，请用 --wordlist 或 --file", 2)
    # 保序去重（防止重复词浪费尝试次数；测试里的 tried 统计的是实际尝试的不同候选）
    seen, uniq = set(), []
    for w in words:
        if w not in seen:
            seen.add(w)
            uniq.append(w)
    words = uniq
    fn = ALGOS[algo][1]
    found, tried = None, 0
    for w in words:
        tried += 1
        if fn(w.encode("utf-8")).hexdigest() == target:
            found = w
            break
    log = ["[哈希爆破] 算法=%s 试了 %d / %d 个候选词（%s）" % (algo, tried, len(words), _dicts.source_label(dict_source))]
    if found is not None:
        log.append("  命中！明文 = %r" % found)
    else:
        log.append("  没命中：换更大的字典（rockyou），或确认算法/加盐（哈希是否是 md5(pass+salt)/hmac）")
    payload = {"ok": True, "algo": algo, "found": found is not None, "plaintext": found, "tried": tried,
               "total": len(words), "dict_source": dict_source}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())