#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rsa_extra.py — RSA 进阶攻击：广播攻击（Håstad）+ Wiener 小私钥指数攻击（CTFkit · Crypto 扩展原创）

  broadcast  --ns "n1,n2,n3" --cs "c1,c2,c3" [--e 3]：同一明文 m^e 用 e 个互素模数广播 → CRT 合并 → 开 e 次整数根
  wiener     --n <N> --e <E> [--c <C>]：e 很大（接近 N）时用连分数逼近 e/N 找 k/d → 分解 N → 解密

用法示例：
    python scripts/crypto/rsa_extra.py --attack broadcast --ns "95,143,391" --cs "10,12,20" --e 3   # 演示用
    python scripts/crypto/rsa_extra.py --attack wiener --n <N> --e <E> --c <C>
"""
import argparse
import json
import math
import sys


def int_nth_root(x: int, n: int):
    """整数 n 次根：返回 (root, exact)。"""
    if x < 0:
        return -1, False
    if x < 2:
        return x, True
    lo, hi = 1, 1 << ((x.bit_length() + n - 1) // n + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** n <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo, lo ** n == x


def crt(pairs):
    """pairs: [(residue, mod)]，返回 (x mod M, M)。"""
    x, m = 0, 1
    for r, n in pairs:
        g = math.gcd(m, n)
        if g != 1:
            raise ValueError("模数不互素: gcd=%d" % g)
        k = ((r - x) % n) * pow(m, -1, n) % n
        x += m * k
        m *= n
        x %= m
    return x, m


def wiener_attack(n: int, e: int):
    """连分数逼近 e/n；返回 (d, p, q) 或 None。"""

    def cont_frac(a, b):
        out = []
        while b:
            out.append(a // b)
            a, b = b, a % b
        return out

    def convergents(cf):
        num0, num1 = 0, 1
        den0, den1 = 1, 0
        for a in cf:
            num0, num1 = num1, a * num1 + num0
            den0, den1 = den1, a * den1 + den0
            yield num1, den1  # k, d

    for k, d in convergents(cont_frac(e, n)):
        if k == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        # p+q = n - phi + 1, pq = n → 判别式
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc < 0:
            continue
        s = math.isqrt(disc)
        if s * s != disc:
            continue
        if (b + s) % 2 != 0:
            continue
        p = (b + s) // 2
        q = (b - s) // 2
        if p * q == n:
            return d, p, q
    return None


def main():
    ap = argparse.ArgumentParser(description="RSA 进阶攻击：广播攻击（Håstad）/ Wiener 小私钥指数攻击",
                                 epilog="示例: rsa_extra.py --attack wiener --n 90581 --e 17993")
    ap.add_argument("--attack", choices=["broadcast", "wiener"], required=True)
    ap.add_argument("--ns", default="", help="broadcast：模数列表，逗号分隔")
    ap.add_argument("--cs", default="", help="broadcast：密文列表，逗号分隔")
    ap.add_argument("--e", type=int, default=3, help="broadcast 公钥指数（默认 3）；wiener 时是公钥 e")
    ap.add_argument("--n", type=int, default=0, help="wiener：模数 n")
    ap.add_argument("--c", type=int, default=0, help="wiener：密文 c（可选，给了就解密输出）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def parse_int(s):
        s = s.strip()
        return int(s, 16) if s.lower().startswith("0x") else int(s)

    if a.attack == "broadcast":
        try:
            ns = [parse_int(x) for x in a.ns.split(",") if x.strip()]
            cs = [parse_int(x) for x in a.cs.split(",") if x.strip()]
        except Exception as e:
            print(json.dumps({"ok": False, "error": "解析数字失败: %s" % e}, ensure_ascii=False) if a.json else "[!] 解析数字失败: %s" % e)
            return 2
        if len(ns) != len(cs) or len(ns) < a.e:
            msg = "需要至少 e=%d 组 (n, c) 且数量一致（现在 %d / %d）" % (a.e, len(ns), len(cs))
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
            return 2
        try:
            x, m = crt(list(zip(cs, ns)))
        except Exception as e:
            print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False) if a.json else "[!] " + str(e))
            return 2
        root, exact = int_nth_root(x, a.e)
        raw = root.to_bytes((root.bit_length() + 7) // 8, "big") if root else b""
        txt = raw.decode("utf-8", "replace")
        lines = ["[广播攻击] 合并模数位宽 %d bit；e=%d 次整数根精确=%s" % (m.bit_length(), a.e, exact),
                 "[明文整数] %d" % root]
        if exact:
            lines.append("[明文文本] %r" % txt)
        else:
            lines.append("[提示] 开根不精确：可能收集的 (n,c) 不够 e 组，或模数不互素，或明文不是直接 m^e")
        payload = {"ok": True, "attack": "broadcast", "e": a.e, "exact": exact, "m": root, "text": txt if exact else ""}
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
        return 0

    # wiener
    if a.n <= 0 or a.e <= 0:
        msg = "wiener 需要 --n 和 --e"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    res = wiener_attack(a.n, a.e)
    if not res:
        msg = "Wiener 攻击失败：e 不够大 / d 不够小，或这个 (n,e) 不可攻击"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 1
    d, p, q = res
    lines = ["[Wiener 攻击成功] d = %d" % d, "[分解] p = %d" % p, "[分解] q = %d" % q]
    payload = {"ok": True, "attack": "wiener", "d": d, "p": p, "q": q}
    if a.c:
        m = pow(a.c, d, a.n)
        raw = m.to_bytes((m.bit_length() + 7) // 8, "big") if m else b""
        txt = raw.decode("utf-8", "replace")
        lines.append("[解密 m] %d" % m)
        lines.append("[明文文本] %r" % txt)
        payload.update({"m": m, "text": txt})
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())