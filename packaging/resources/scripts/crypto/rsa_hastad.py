#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rsa_hastad.py — RSA 低加密指数广播攻击（Håstad broadcast）：同一明文用 e 个互素模数加密 → CRT 合并 → 开 e 次方（CTFkit · 密码学原创 · 第 20 轮）

题目给 e（一般 3、5）和 e 组 (n_i, c_i)，明文相同且 n_i 两两互素：把 c_i 用 CRT 合并得到 m^e mod (∏n_i)，
只要 m^e < ∏n_i 就能直接整数开 e 次方得到 m（不用分解任何 n）。本工具输出 CRT 结果、是否整开、明文与 flag 特征。

用法示例：
    python scripts/crypto/rsa_hastad.py --e 3 --triples "N1,C1;N2,C2;N3,C3"
    python scripts/crypto/rsa_hastad.py --e 3 --triples "..." --json
"""
import argparse
import json
import re
import sys

FLAG_RE = re.compile(r"(?:flag|ctf)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)


def iroot(x: int, k: int):
    if x < 0:
        return None
    lo, hi = 0, 1
    while hi ** k <= x:
        hi <<= 1
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if mid ** k <= x:
            lo = mid
        else:
            hi = mid
    return lo


def crt(pairs):
    n_prod = 1
    for _n, _c in pairs:
        n_prod *= _n
    total = 0
    for n_i, c_i in pairs:
        M = n_prod // n_i
        total = (total + c_i * M * pow(M, -1, n_i)) % n_prod
    return total, n_prod


def main():
    ap = argparse.ArgumentParser(description="RSA 低加密指数广播攻击：e 组 (n,c) → CRT 合并 c → 开 e 次方还原明文",
                                 epilog="示例: rsa_hastad.py --e 3 --triples \"n1,c1;n2,c2;n3,c3\" --json")
    ap.add_argument("--e", type=int, default=3, help="公钥指数（默认 3）")
    ap.add_argument("--triples", required=True, help="多组 n,c：每项 \"n,c\"，多项用分号分隔：\"n1,c1;n2,c2;n3,c3\"")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if a.e < 2:
        return fail("--e 至少 2")
    pairs = []
    for item in a.triples.split(";"):
        item = item.strip()
        if not item:
            continue
        if "," not in item:
            return fail("每组要是 \"n,c\" 形式，收到: %r" % item)
        ns, _, cs = item.partition(",")
        try:
            pairs.append((int(ns.strip()), int(cs.strip())))
        except ValueError:
            return fail("n/c 要是十进制整数: %r" % item)
    if len(pairs) < a.e:
        return fail("Håstad 广播需要至少 e=%d 组 (n,c)，只给了 %d 组" % (a.e, len(pairs)))
    ns = [p[0] for p in pairs]
    if len(set(ns)) != len(ns):
        return fail("n 有重复：广播攻击要求 e 个互不相同的模数")
    check = crt(pairs)
    m_pow, N = check
    root = iroot(m_pow, a.e)
    exact = root is not None and root ** a.e == m_pow
    out = {"ok": True, "e": a.e, "groups": len(pairs), "exact_root": exact}
    log = ["[Håstad 广播] e=%d，%d 组模数，CRT 合并得到 m^e mod N（N 约 %d 位）" % (a.e, len(pairs), N.bit_length())]
    if exact:
        m = root
        out["m"] = str(m)
        length = max(1, (m.bit_length() + 7) // 8)
        pt = None
        for ln in (length,):
            try:
                b = m.to_bytes(ln, "big")
            except OverflowError:
                continue
            txt = b.decode("utf-8", "ignore")
            if txt and all(32 <= ord(ch) < 127 or ch in "\r\n\t" for ch in txt):
                pt = txt.strip("\x00")
        out["plaintext"] = pt
        out["flags"] = FLAG_RE.findall(pt or "")
        log.append("  完全 e 次方 ✓  m=%d" % m)
        if pt:
            log.append("  明文: %r" % pt)
        if out["flags"]:
            log.append("  flag 特征: %s" % ", ".join(out["flags"]))
    else:
        out["crt_value"] = str(m_pow)
        out["N"] = str(N)
        log.append("  [!] 不是完全 e 次方：m^e 可能 >= N（需要更多组），或各组明文并不相同/有填充")
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())