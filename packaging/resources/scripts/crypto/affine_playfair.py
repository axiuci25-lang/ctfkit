#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""affine_playfair.py — 古典密码补遗：仿射 / Playfair / 波利比奥斯方阵（CTFkit · Crypto 扩展原创）

  affine    仿射密码 c = (a*x + b) mod 26；decrypt/encrypt 需 --a --b（a 必须与 26 互素）；brute 枚举 312 组按英文卡方打分排 Top10
  playfair  5×5 方阵（I/J 合并）；--key 生成方阵，两字母一组加密/解密（自动补 X 拆重复字母）
  polybius  5×5 方阵（可带 --key）；encode 字母 → 行列数字；decode 数字对 → 字母（分隔符可任意）

用法示例：
    python scripts/crypto/affine_playfair.py --cipher affine --mode brute --text "IHHWV"
    python scripts/crypto/affine_playfair.py --cipher playfair --mode encrypt --key "MONARCHY" --text "instruments"
    python scripts/crypto/affine_playfair.py --cipher polybius --mode encode --text "HELLO"
"""
import argparse
import json
import math
import sys

FREQ = {'a': .08167, 'b': .01492, 'c': .02782, 'd': .04253, 'e': .12702, 'f': .02228, 'g': .02015, 'h': .06094,
        'i': .06966, 'j': .00153, 'k': .00772, 'l': .04025, 'm': .02406, 'n': .06749, 'o': .07507, 'p': .01929,
        'q': .00095, 'r': .05987, 's': .06327, 't': .09056, 'u': .02758, 'v': .00978, 'w': .02360, 'x': .00150,
        'y': .01974, 'z': .00074}


def english_score(s: str) -> float:
    """卡方距离，越小越像英文（只看字母）。"""
    letters = [c for c in s.lower() if c.isalpha()]
    if not letters:
        return 1e9
    n = len(letters)
    chi = 0.0
    for ch, p in FREQ.items():
        exp = p * n
        obs = letters.count(ch)
        chi += (obs - exp) ** 2 / exp
    return chi


def affine_decrypt(s: str, a: int, b: int) -> str:
    inv = pow(a, -1, 26)
    out = []
    for c in s:
        if c.isalpha():
            x = ord(c.lower()) - 97
            y = (inv * (x - b)) % 26
            out.append(chr(97 + y).upper() if c.isupper() else chr(97 + y))
        else:
            out.append(c)
    return "".join(out)


def affine_encrypt(s: str, a: int, b: int) -> str:
    out = []
    for c in s:
        if c.isalpha():
            x = ord(c.lower()) - 97
            y = (a * x + b) % 26
            out.append(chr(97 + y).upper() if c.isupper() else chr(97 + y))
        else:
            out.append(c)
    return "".join(out)


def make_square(key: str):
    seen = []
    for ch in (key or "").upper().replace("J", "I"):
        if ch.isalpha() and ch not in seen:
            seen.append(ch)
    for ch in "ABCDEFGHIKLMNOPQRSTUVWXYZ":  # 无 J
        if ch not in seen:
            seen.append(ch)
    return seen


def _pos(sq, ch):
    ch = "I" if ch == "J" else ch
    i = sq.index(ch)
    return divmod(i, 5)


def playfair(text: str, key: str, decrypt: bool) -> str:
    sq = make_square(key)
    letters = [c.upper() if c.isalpha() else "" for c in text]
    letters = [("I" if c == "J" else c) for c in letters if c]
    pairs = []
    i = 0
    while i < len(letters):
        a = letters[i]
        if i + 1 < len(letters) and letters[i + 1] != a:
            pairs.append((a, letters[i + 1]))
            i += 2
        else:
            pairs.append((a, "X"))
            i += 1
    out = []
    for a, b in pairs:
        r1, c1 = _pos(sq, a)
        r2, c2 = _pos(sq, b)
        if r1 == r2:
            c1, c2 = ((c1 - 1) % 5, (c2 - 1) % 5) if decrypt else ((c1 + 1) % 5, (c2 + 1) % 5)
        elif c1 == c2:
            r1, r2 = ((r1 - 1) % 5, (r2 - 1) % 5) if decrypt else ((r1 + 1) % 5, (r2 + 1) % 5)
        else:
            if decrypt:
                c1, c2 = c2, c1
            else:
                c1, c2 = c2, c1
        out.append(sq[r1 * 5 + c1] + sq[r2 * 5 + c2])
    return "".join(out)


def polybius(seq, mode: str, key: str) -> str:
    sq = make_square(key)
    if mode == "encode":
        out = []
        for c in seq.upper():
            if c == "J":
                c = "I"
            if c.isalpha():
                r, col = _pos(sq, c)
                out.append(str(r + 1) + str(col + 1))
        return " ".join(out)
    digits = [c for c in seq if c.isdigit()]
    out = []
    for i in range(0, len(digits) - 1, 2):
        r, col = int(digits[i]) - 1, int(digits[i + 1]) - 1
        if 0 <= r < 5 and 0 <= col < 5:
            out.append(sq[r * 5 + col])
    return "".join(out)


def main():
    ap = argparse.ArgumentParser(description="古典密码补遗：仿射（含爆破）/ Playfair / 波利比奥斯方阵",
                                 epilog="示例: affine_playfair.py --cipher affine --mode brute --text \"IHHWV\"")
    ap.add_argument("--cipher", choices=["affine", "playfair", "polybius"], required=True)
    ap.add_argument("--mode", choices=["encrypt", "decrypt", "brute"], default=None)
    ap.add_argument("--text", required=True)
    ap.add_argument("--key", default="", help="playfair / polybius 的密钥词")
    ap.add_argument("--a", type=int, default=5, help="仿射 a（默认 5）")
    ap.add_argument("--b", type=int, default=8, help="仿射 b（默认 8）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    if a.cipher == "affine":
        mode = a.mode or "decrypt"
        if mode == "decrypt":
            if math.gcd(a.a, 26) != 1:
                print(json.dumps({"ok": False, "error": "a=%d 与 26 不互素，无法解密" % a.a}, ensure_ascii=False) if a.json else "[!] a=%d 与 26 不互素（可取值 1,3,5,7,9,11,15,17,19,21,23,25）" % a.a)
                return 2
            res = affine_decrypt(a.text, a.a, a.b)
            payload = {"ok": True, "cipher": "affine", "mode": "decrypt", "a": a.a, "b": a.b, "output": res}
            lines = ["[仿射解密 a=%d b=%d] %s" % (a.a, a.b, res)]
        elif mode == "encrypt":
            res = affine_encrypt(a.text, a.a, a.b)
            payload = {"ok": True, "cipher": "affine", "mode": "encrypt", "a": a.a, "b": a.b, "output": res}
            lines = ["[仿射加密 a=%d b=%d] %s" % (a.a, a.b, res)]
        else:
            cands = []
            for aa in range(26):
                if math.gcd(aa, 26) != 1:
                    continue
                for bb in range(26):
                    dec = affine_decrypt(a.text, aa, bb)
                    cands.append((english_score(dec), aa, bb, dec))
            cands.sort()
            lines = ["[仿射爆破] 312 组里按英文卡方排 Top10（分数越小越像英文）："]
            for sc, aa, bb, dec in cands[:10]:
                lines.append("  a=%-2d b=%-2d  分数 %7.2f  %s" % (aa, bb, sc, dec[:70]))
            payload = {"ok": True, "cipher": "affine", "mode": "brute",
                       "candidates": [{"a": aa, "b": bb, "score": round(sc, 2), "text": dec} for sc, aa, bb, dec in cands[:10]]}
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
        return 0

    mode = a.mode or "decrypt"
    if a.cipher == "playfair":
        if a.key.strip() == "":
            print(json.dumps({"ok": False, "error": "playfair 需要 --key"}, ensure_ascii=False) if a.json else "[!] playfair 需要 --key")
            return 2
        res = playfair(a.text, a.key, decrypt=(mode != "encrypt"))
        sq = make_square(a.key)
        lines = ["[Playfair %s] 方阵: %s" % (mode, " ".join("".join(sq[i * 5:(i + 1) * 5]) for i in range(5))),
                 "[结果] %s" % res]
        payload = {"ok": True, "cipher": "playfair", "mode": mode, "output": res, "square": ["".join(sq[i * 5:(i + 1) * 5]) for i in range(5)]}
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
        return 0

    # polybius：默认 decode（数字对 → 字母），encrypt 时 encode（字母 → 行列数字）
    pm = "encode" if mode == "encrypt" else "decode"
    res = polybius(a.text, pm, a.key)
    payload = {"ok": True, "cipher": "polybius", "mode": pm, "output": res}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "[波利比奥斯 %s] %s" % (pm, res))
    return 0


if __name__ == "__main__":
    sys.exit(main())