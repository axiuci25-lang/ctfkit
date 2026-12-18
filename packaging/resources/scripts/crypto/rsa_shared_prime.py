#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rsa_shared_prime.py — RSA 共享素数攻击（CTFkit · crypto 原创）

给定两个 RSA 模数 n1, n2（共享同一素数 p），gcd(n1, n2) 分解出 p，恢复两个模数的
p/q/phi/d；给出 --c 时尝试用对应私钥解密（自动尝试 n1 / n2）。
"""
import argparse
import json
import sys


def to_int(s):
    s = str(s).strip().replace("_", "")
    try:
        return int(s, 0)
    except ValueError:
        try:
            return int(s, 16)
        except ValueError:
            raise ValueError("无法解析整数: %r" % s[:40])


def egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def modinv(a, m):
    g, x, _ = egcd(a, m)
    if g != 1:
        return None
    return x % m


def int_to_bytes(x):
    if x == 0:
        return b"\x00"
    return x.to_bytes((x.bit_length() + 7) // 8, "big")


def main():
    ap = argparse.ArgumentParser(description="RSA 共享素数攻击（gcd(n1,n2) 分解）")
    ap.add_argument("--n1", required=True, help="模数 n1（十进制/0x 十六进制）")
    ap.add_argument("--n2", required=True, help="模数 n2")
    ap.add_argument("--e", default="65537", help="公钥指数 e（默认 65537）")
    ap.add_argument("--c", help="可选：密文 c（会自动尝试 n1 与 n2 对应私钥）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        n1, n2, e = to_int(a.n1), to_int(a.n2), to_int(a.e)
        if n1 <= 1 or n2 <= 1 or e <= 1:
            raise ValueError("n1/n2/e 必须 > 1")
        if n1 == n2:
            raise ValueError("n1 与 n2 相同：没有两个不同模数无法做共享素数攻击")
        c = to_int(a.c) if a.c else None
    except ValueError as err:
        print(json.dumps({"ok": False, "error": str(err)}, ensure_ascii=False)); return 2

    g = __import__("math").gcd(n1, n2)
    shared = 1 < g < min(n1, n2)
    out = {"ok": True, "n1": n1, "n2": n2, "e": e, "shared_prime": shared,
           "gcd": str(g), "verdict": "shared" if shared else "none"}
    if not shared:
        out["message"] = "gcd(n1,n2) 没有给出非平凡因子（无共享素数，或 n1==n2）"
        print(json.dumps(out, ensure_ascii=False) if a.json else "[rsa_shared_prime] 未发现共享素数 (gcd=%s)" % g)
        return 0
    p = g
    q1, q2 = n1 // p, n2 // p
    phi1, phi2 = (p - 1) * (q1 - 1), (p - 1) * (q2 - 1)
    d1, d2 = modinv(e, phi1), modinv(e, phi2)
    out.update({"p": str(p), "q1": str(q1), "q2": str(q2),
                "phi1": str(phi1), "phi2": str(phi2),
                "d1": str(d1) if d1 else None, "d2": str(d2) if d2 else None,
                "verified": p * q1 == n1 and p * q2 == n2})
    if c is not None:
        dec = {}
        if d1:
            m1 = pow(c, d1, n1)
            b1 = int_to_bytes(m1)
            dec["n1"] = {"m": str(m1), "hex": b1.hex(), "text": b1.decode("utf-8", "replace")[:200]}
        if d2:
            m2 = pow(c, d2, n2)
            b2 = int_to_bytes(m2)
            dec["n2"] = {"m": str(m2), "hex": b2.hex(), "text": b2.decode("utf-8", "replace")[:200]}
        out["decrypted"] = dec
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=1))
    else:
        print("[rsa_shared_prime] 共享素数 p=%s" % out["p"])
        print("  q1=%s d1=%s" % (out["q1"], out["d1"]))
        print("  q2=%s d2=%s" % (out["q2"], out["d2"]))
        if "decrypted" in out:
            for k, v in out["decrypted"].items():
                print("  decrypt(%s): hex=%s text=%r" % (k, v["hex"][:80], v["text"][:80]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)