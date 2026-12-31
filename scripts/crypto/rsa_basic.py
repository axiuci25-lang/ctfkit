#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rsa_basic.py — RSA 基础（CTFkit · Crypto 首批 5 个原创示范之一）

子功能（--action）：
  auto            自动：有 p/q → 解密；给了第二组 (n2,e2,c2) → 共模攻击；否则先分解 n（试除 + 费马 + Pollard rho），
                  分解成功且给了 c → 解密；n 太大分不动且 e 很小 → 小公钥指数开方攻击
  factor          只分解 n（试除 → 费马分解（p、q 接近时秒杀）→ Pollard rho）
  decrypt         已知 p、q（或能分解出 p、q），解 m = c^d mod n 并尝试按文本显示
  small_e         小公钥指数攻击：枚举 k 使 c + k·n 是完全 e 次方
  common_modulus  共模攻击：同一 n、两组 (e1,c1) (e2,c2)，gcd(e1,e2)=1 时无需私钥恢复 m

用法示例：
    python scripts/crypto/rsa_basic.py --n 3233 --e 17 --c 2790 --p 61 --q 53
    python scripts/crypto/rsa_basic.py --n <大数> --e 65537 --c <密文>            # auto：会尝试费马/rho 分解
    python scripts/crypto/rsa_basic.py --n <n> --e 3 --c <c>                      # 自动落到 small_e
    python scripts/crypto/rsa_basic.py --n <n> --e 17 --c <c1> --e2 13 --c2 <c2>  # 共模攻击
    python scripts/crypto/rsa_basic.py ... --json
"""
import argparse
import json
import math
import re
import random
import sys

FLAG_RE = re.compile(r"(picoctf|sun|flag|ctf|ctfshow|isctf|jxq|nssctf|hitcon|actf)\{[^{}\r\n]{1,200}\}", re.I)


# ---------------------------------------------------------------- 整数工具
def iroot(x: int, n: int) -> int:
    """整数 n 次方根 floor(x^(1/n))，二分实现（x 很大也适用）。"""
    if x < 0:
        raise ValueError("负数不能开偶次方")
    if x < 2 or n == 1:
        return x
    hi = 1 << ((x.bit_length() + n - 1) // n)
    lo = 0
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** n <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


def long_to_bytes(m: int) -> bytes:
    if m == 0:
        return b"\x00"
    return m.to_bytes((m.bit_length() + 7) // 8, "big")


def bytes_to_long(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _decode_bytes(b: bytes) -> str:
    for enc in ("utf-8", "gbk"):
        try:
            t = b.decode(enc)
            if t and all(c.isprintable() or c in "\r\n\t" for c in t):
                return t
        except UnicodeDecodeError:
            pass
    return ""


# ---------------------------------------------------------------- 素性 / 分解
_SMALL_PRIMES = None


def small_primes(limit: int = 20000):
    global _SMALL_PRIMES
    if _SMALL_PRIMES is None:
        sieve = bytearray(b"\x01") * (limit + 1)
        sieve[0:2] = b"\x00\x00"
        for i in range(2, int(limit ** 0.5) + 1):
            if sieve[i]:
                sieve[i * i::i] = b"\x00" * len(sieve[i * i::i])
        _SMALL_PRIMES = [i for i in range(2, limit + 1) if sieve[i]]
    return _SMALL_PRIMES


def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def fermat_factor(n: int, max_iter: int = 50000):
    """p、q 很接近时：n = a^2 - b^2 → 从 ceil(sqrt(n)) 往上试。"""
    if n % 2 == 0:
        return 2, n // 2
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and p * q == n:
                return p, q
        a += 1
    return None


def pollard_rho(n: int, max_rounds: int = 60, max_steps: int = 100000):
    """Pollard rho（Brent 风格简化版）：对大素因子也能较快撞出因子。

    max_steps 是全部轮次合计的迭代步数上限，避免超大合数在无界 while 里卡死到
    外部工具超时；步数耗尽返回 None，调用方按「无法分解」快速失败。
    """
    if n % 2 == 0:
        return 2
    rnd = random.Random(0xC7F)  # 固定种子：同输入结果可复现
    steps = 0
    for _ in range(max_rounds):
        if steps >= max_steps:
            break
        c = rnd.randrange(1, n)
        x, y, d = rnd.randrange(2, n), 0, 1
        y = x
        while d == 1 and steps < max_steps:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
            steps += 1
        if d == 1:
            return None
        if d != n:
            return d
    return None


def factorize(n: int):
    """返回 (p, q)（先试除、再费马、再 Pollard rho）；分不出来返回 None。"""
    if n <= 1:
        return None
    for p in small_primes():
        if p * p > n:
            break
        if n % p == 0:
            return p, n // p
    if is_probable_prime(n):
        return None  # n 本身就是素数，没有可分解的因子对
    r = fermat_factor(n)
    if r:
        return r
    d = pollard_rho(n)
    if d and d != n:
        return d, n // d
    return None


# ---------------------------------------------------------------- 攻击 / 解密
def decrypt_with_pq(n: int, e: int, c: int, p: int, q: int):
    lam = math.lcm(p - 1, q - 1)
    try:
        d = pow(e, -1, lam)
    except ValueError:
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)
    m = pow(c, d, n)
    b = long_to_bytes(m)
    return d, m, b, _decode_bytes(b)


def small_e_attack(c: int, e: int, n: int, max_k: int = 100000):
    """枚举 k：m = (c + k*n)^(1/e)，先判完全 e 次方；命中返回 (k, m)。"""
    for k in range(max_k):
        x = c + k * n
        r = iroot(x, e)
        if r ** e == x:
            return k, r
    return None


def common_modulus_attack(n: int, e1: int, c1: int, e2: int, c2: int):
    """共模攻击：gcd(e1,e2)=1 时用扩展欧几里得求 a·e1 + b·e2 = 1 ⇒ m = c1^a · c2^b mod n。"""
    g, a, b = egcd(e1, e2)
    if g != 1:
        return None, "gcd(e1,e2)=%d ≠ 1，先除公因子再试" % g
    try:
        m = (pow(c1, a, n) * pow(c2, b, n)) % n
    except ValueError as ex:
        return None, "求逆失败（密文与 n 不互素？）：%s" % ex
    return m, "a=%d, b=%d（a·e1 + b·e2 = 1）" % (a, b)


def egcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


# ---------------------------------------------------------------- 输出
def emit(a, payload, lines):
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        for ln in lines:
            print(ln)


def _show_bytes(b: bytes, text: str) -> str:
    if text:
        star = "  ★ 含 flag 特征" if FLAG_RE.search(text) else ""
        return "文本: %s  (hex: %s)%s" % (text, b.hex(), star)
    return "hex: %s" % b.hex()


def _do_decrypt(n, e, c, p, q, lines, payload):
    d, m, b, text = decrypt_with_pq(n, e, c, p, q)
    lines.append("[私钥] p=%s" % p)
    lines.append("       q=%s" % q)
    lines.append("       d = e^-1 mod lcm(p-1,q-1) = %s" % d)
    lines.append("[明文] m = %s" % m)
    lines.append("       %s" % _show_bytes(b, text))
    payload.update({"p": str(p), "q": str(q), "d": str(d), "m": str(m), "hex": b.hex(), "text": text})
    return text


def main():
    ap = argparse.ArgumentParser(
        description="RSA 基础：分解（试除/费马/Pollard rho）、已知 p/q 解密、小公钥指数、共模攻击",
        epilog="示例: rsa_basic.py --n 3233 --e 17 --c 2790 --p 61 --q 53",
    )
    ap.add_argument("--action", choices=["auto", "factor", "decrypt", "small_e", "common_modulus"], default="auto")
    ap.add_argument("--n", required=True, help="模数 n（十进制大整数）")
    ap.add_argument("--e", default="65537", help="公钥指数 e（默认 65537）")
    ap.add_argument("--c", default="", help="密文 c（十进制）")
    ap.add_argument("--p", default="", help="已知素因子 p")
    ap.add_argument("--q", default="", help="已知素因子 q")
    ap.add_argument("--n2", default="", help="共模攻击：第二组的 n（通常与 --n 相同，可省）")
    ap.add_argument("--e2", default="", help="共模攻击：第二个公钥指数 e2")
    ap.add_argument("--c2", default="", help="共模攻击：第二个密文 c2")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    try:
        n = int(a.n.strip())
        e = int(a.e.strip()) if a.e else 0
        c = int(a.c.strip()) if a.c else 0
        p = int(a.p.strip()) if a.p else 0
        q = int(a.q.strip()) if a.q else 0
        e2 = int(a.e2.strip()) if a.e2 else 0
        c2 = int(a.c2.strip()) if a.c2 else 0
    except ValueError as ex:
        print("[!] 数字解析失败：%s" % ex, file=sys.stderr)
        return 2

    lines = ["[输入] n = %d（%d bit）  e = %d%s" % (n, n.bit_length(), e, "  c = %d" % c if c else "")]
    payload = {"ok": True, "action": a.action, "n_bits": n.bit_length(), "e": e}

    # ---------- 明确动作 ----------
    if a.action == "common_modulus" or (a.action == "auto" and e2 and c2 and c and not (p and q)):
        if not (e2 and c2):
            lines.append("[!] 共模攻击需要 --e2 与 --c2")
            emit(a, {**payload, "ok": False, "error": "missing e2/c2"}, lines)
            return 2
        n2 = int(a.n2) if a.n2 else n
        m, note = common_modulus_attack(n, e, c, e2, c2) if n2 == n else (None, "n2 与 n 不同，无法共模攻击")
        if m is None:
            lines.append("[共模攻击] 失败：%s" % note)
            emit(a, {**payload, "ok": False, "error": note}, lines)
            return 1
        b = long_to_bytes(m)
        text = _decode_bytes(b)
        lines.append("[共模攻击] e1=%d e2=%d  %s" % (e, e2, note))
        lines.append("            m = %d" % m)
        lines.append("            %s" % _show_bytes(b, text))
        emit(a, {**payload, "m": str(m), "hex": b.hex(), "text": text, "note": note}, lines)
        return 0

    if a.action == "small_e" or (a.action == "auto" and c and e and e <= 11 and not (p and q)):
        if not (c and e):
            lines.append("[!] small_e 需要 --c 与 --e")
            emit(a, {**payload, "ok": False, "error": "missing c/e"}, lines)
            return 2
        r = small_e_attack(c, e, n)
        if r is None:
            lines.append("[小公钥指数] 枚举 100000 个 k 没找到整 e 次方（可能 c 不是直接 m^e，或被填充过）")
            emit(a, {**payload, "ok": False, "error": "small_e not found"}, lines)
            return 1
        k, m = r
        b = long_to_bytes(m)
        text = _decode_bytes(b)
        lines.append("[小公钥指数] 命中：k = %d，m = (c + k·n)^(1/%d)" % (k, e))
        lines.append("            m = %d" % m)
        lines.append("            %s" % _show_bytes(b, text))
        emit(a, {**payload, "k": k, "m": str(m), "hex": b.hex(), "text": text}, lines)
        return 0

    if a.action == "decrypt" or (a.action == "auto" and p and q and c):
        if not (p and q):
            lines.append("[!] decrypt 需要 --p 与 --q")
            emit(a, {**payload, "ok": False, "error": "missing p/q"}, lines)
            return 2
        if not c:
            lines.append("[!] decrypt 需要 --c")
            emit(a, {**payload, "ok": False, "error": "missing c"}, lines)
            return 2
        if p * q != n:
            lines.append("[!] 警告：p*q ≠ n，仍按 p、q 计算（请检查输入）")
        _do_decrypt(n, e, c, p, q, lines, payload)
        emit(a, payload, lines)
        return 0

    # ---------- factor / auto 的分解分支 ----------
    fac = factorize(n)
    if fac is None:
        lines.append("[分解] 没能分解 n（它本身可能就是素数，或两个因子都很大且不相近）。")
        lines.append("       建议：换思路 → 共模攻击（--e2/--c2）、小公钥指数（--action small_e）；")
        lines.append("       或检查是不是低加密指数 / 广播攻击 / dp 泄露 / 已知高位等题型。")
        emit(a, {**payload, "ok": False, "error": "cannot factor n"}, lines)
        return 1
    pf, qf = fac
    lines.append("[分解] p = %s" % pf)
    lines.append("       q = %s" % qf)
    payload.update({"p": str(pf), "q": str(qf)})
    if c and e:
        _do_decrypt(n, e, c, pf, qf, lines, payload)
    emit(a, payload, lines)
    return 0


if __name__ == "__main__":
    sys.exit(main())