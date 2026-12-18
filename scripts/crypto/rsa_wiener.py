#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rsa_wiener.py — RSA Wiener 连分数攻击：小私钥指数 d 直接秒破（CTFkit · 密码学原创 · 第 20 轮）

当 d < N^0.25 / 3 时，e/n 的连分数展开的某个渐进分数就是 k/d：对每个渐进分数 k/d 算 phi = (e*d-1)/k，
解 x^2 - (n-phi+1)x + n = 0，判别式是完全平方就得到 p、q 与 d；给了密文 c 时顺手解出明文并从解出的明文里找 flag 特征。

用法示例：
    python scripts/crypto/rsa_wiener.py --n 100160063 --e 40007977 --c 123456
    python scripts/crypto/rsa_wiener.py --n <n> --e <e> --json
"""
import argparse
import json
import math
import re
import sys

FLAG_RE = re.compile(r"(?:flag|ctf)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)


def convergents(num: int, den: int):
    """e/n 的连分数渐进分数 (h/k)。"""
    h0, h1 = 0, 1
    k0, k1 = 1, 0
    a, b = num, den
    while b:
        q = a // b
        a, b = b, a - q * b
        h0, h1 = h1, q * h1 + h0
        k0, k1 = k1, q * k1 + k0
        yield h1, k1


def wiener(n: int, e: int):
    for k, d in convergents(e, n):
        if k == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        r = math.isqrt(disc)
        if r * r != disc:
            continue
        p, q = (s + r) // 2, (s - r) // 2
        if p * q == n and d % 2 == 1:
            return {"d": d, "p": p, "q": q, "phi": phi}
    return None


def decode_msg(m: int, n: int):
    if m <= 0:
        return None
    length = max(1, (n.bit_length() + 7) // 8)
    for ln in (length, (m.bit_length() + 7) // 8):
        if ln <= 0:
            continue
        try:
            b = m.to_bytes(ln, "big")
        except OverflowError:
            continue
        txt = b.decode("utf-8", "ignore")
        if txt and all(32 <= ord(ch) < 127 or ch in "\r\n\t" for ch in txt):
            return txt.strip("\x00")
    return None


def main():
    ap = argparse.ArgumentParser(description="RSA Wiener 连分数攻击：私钥指数 d 很小时直接恢复 p/q/d 并解密",
                                 epilog="示例: rsa_wiener.py --n 100160063 --e 40007977 --c 123456 --json")
    ap.add_argument("--n", required=True, help="模数 n（十进制）")
    ap.add_argument("--e", required=True, help="公钥指数 e（十进制）")
    ap.add_argument("--c", default="", help="可选：密文 c（十进制），找到 d 后解密")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        n, e = int(a.n), int(a.e)
    except ValueError:
        return fail("--n / --e 要是十进制整数")
    if n <= 1 or e <= 1:
        return fail("n / e 太小")
    r = wiener(n, e)
    if not r:
        log = ["[Wiener] 没找到小 d（不满足 d < N^0.25/3）。可以换低加密指数广播（rsa_hastad）/ 共模 / 费马分解（rsa_basic）试试"]
        print(json.dumps({"ok": True, "found": False, "hints": ["small_e", "fermat", "common_modulus", "pollard"]}, ensure_ascii=False) if a.json else "\n".join(log))
        return 0
    out = {"ok": True, "found": True, "d": str(r["d"]), "p": str(r["p"]), "q": str(r["q"]), "phi": str(r["phi"])}
    log = ["[Wiener] 命中！d=%d" % r["d"], "  p=%d" % r["p"], "  q=%d" % r["q"]]
    if a.c:
        try:
            c = int(a.c)
            m = pow(c, r["d"], n)
            out["m"] = str(m)
            pt = decode_msg(m, n)
            out["plaintext"] = pt
            out["flags"] = FLAG_RE.findall(pt or "")
            log.append("  m=%d" % m)
            if pt:
                log.append("  明文: %r" % pt)
            if out["flags"]:
                log.append("  flag 特征: %s" % ", ".join(out["flags"]))
        except ValueError:
            log.append("  [!] --c 不是十进制整数，跳过解密")
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())