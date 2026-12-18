#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""classical_cipher.py — 古典密码（CTFkit · Crypto 首批 5 个原创示范之一）

子功能（--cipher）：
  railfence  栅栏密码：encode 需要 --rails；decode 时 --rails 0 = 对 2..12 栏全部爆破（按可疑度排序）
  vigenere   维吉尼亚：--key 给密钥，同时试 +key / -key 两个方向；不给 --key 时做密钥长度估计（重合指数 IC）
  bacon      培根密码：把 A/B（或任意两字符）5 位一组，26 字母版 + 24 字母版（I/J、U/V 合并）都试
  freq       频率分析：字母频率 + 重合指数 IC + 凯撒 26 移位卡方打分 Top 5

用法示例：
    python scripts/crypto/classical_cipher.py --input "WECRLTEERDSOEEFEAOCAIVDEN" --cipher railfence
    python scripts/crypto/classical_cipher.py --input "LXFOPVEFRNHR" --cipher vigenere --key LEMON
    python scripts/crypto/classical_cipher.py --input "0110000101100010..." --cipher bacon
    python scripts/crypto/classical_cipher.py --input "KHOOR ZRUOG" --cipher freq
    python scripts/crypto/classical_cipher.py --input "ATTACKATDAWN" --cipher railfence --action encode --rails 3 --json
"""
import argparse
import json
import math
import re
import sys
from collections import Counter

FLAG_RE = re.compile(r"(flag|ctf|ctfshow|isctf|jxq|nssctf|hitcon|actf)\{[^}\r\n]{1,200}\}", re.I)
ENGLISH_FREQ = {
    'A': 8.167, 'B': 1.492, 'C': 2.782, 'D': 4.253, 'E': 12.702, 'F': 2.228, 'G': 2.015, 'H': 6.094,
    'I': 6.966, 'J': 0.153, 'K': 0.772, 'L': 4.025, 'M': 2.406, 'N': 6.749, 'O': 7.507, 'P': 1.929,
    'Q': 0.095, 'R': 5.987, 'S': 6.327, 'T': 9.056, 'U': 2.758, 'V': 0.978, 'W': 2.360, 'X': 0.150,
    'Y': 1.974, 'Z': 0.074,
}


# ---------------------------------------------------------------- 栅栏
def railfence_encode(text: str, rails: int) -> str:
    if rails <= 1:
        return text
    rows = [""] * rails
    r, step = 0, 1
    for ch in text:
        rows[r] += ch
        if r == 0:
            step = 1
        elif r == rails - 1:
            step = -1
        r += step
    return "".join(rows)


def railfence_decode(cipher: str, rails: int) -> str:
    if rails <= 1 or rails >= len(cipher):
        return cipher
    n = len(cipher)
    pattern = []
    r, step = 0, 1
    for _ in range(n):
        pattern.append(r)
        if r == 0:
            step = 1
        elif r == rails - 1:
            step = -1
        r += step
    counts = Counter(pattern)
    rows, pos = [], 0
    for i in range(rails):
        rows.append(cipher[pos:pos + counts[i]])
        pos += counts[i]
    idx = [0] * rails
    out = []
    for r in pattern:
        out.append(rows[r][idx[r]])
        idx[r] += 1
    return "".join(out)


# ---------------------------------------------------------------- 维吉尼亚
def vigenere(text: str, key: str, decrypt: bool = False) -> str:
    k = [ord(c.upper()) - 65 for c in key if c.isalpha()]
    if not k:
        raise ValueError("密钥里没有字母")
    out, i = [], 0
    for ch in text:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            shift = k[i % len(k)]
            if decrypt:
                shift = -shift
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            i += 1
        else:
            out.append(ch)
    return "".join(out)


def index_of_coincidence(letters: str) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    c = Counter(letters.upper())
    return sum(v * (v - 1) for v in c.values()) / (n * (n - 1))


def vigenere_keylen_guess(text: str, max_len: int = 12):
    letters = re.sub(r"[^A-Za-z]", "", text).upper()
    res = []
    for kl in range(1, min(max_len, max(1, len(letters) // 3)) + 1):
        ics = []
        for i in range(kl):
            col = letters[i::kl]
            ics.append(index_of_coincidence(col))
        avg = sum(ics) / len(ics) if ics else 0.0
        res.append((kl, avg))
    res.sort(key=lambda x: -x[1])
    return res


# ---------------------------------------------------------------- 培根
BACON_26 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
BACON_24 = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # I/J 合并、U/V 合并的 24 字母旧表


def _bacon_bits(text: str):
    """抽出 A/B（或 0/1）位串：A/0=0，B/1=1；其它字符忽略。"""
    bits = []
    for ch in text.upper():
        if ch in ("A", "0"):
            bits.append(0)
        elif ch in ("B", "1"):
            bits.append(1)
    return bits


def bacon_decode(text: str):
    bits = _bacon_bits(text)
    if len(bits) < 5:
        return []
    out = []
    for name, table in (("26字母表", BACON_26), ("24字母表(I/J,U/V合并)", BACON_24)):
        s = []
        for i in range(0, len(bits) - len(bits) % 5, 5):
            v = 0
            for b in bits[i:i + 5]:
                v = (v << 1) | b
            if v < len(table):
                s.append(table[v])
        out.append((name, "".join(s)))
    return out


# ---------------------------------------------------------------- 频率分析
def freq_analysis(text: str):
    letters = [c.upper() for c in text if c.isalpha() and c.isascii()]
    n = len(letters)
    counts = Counter(letters)
    total = sum(counts.values()) or 1
    freq_table = [(ch, counts.get(ch, 0) / total * 100.0) for ch in BACON_26]
    ic = index_of_coincidence("".join(letters))
    # 凯撒 26 移位卡方打分
    scored = []
    for shift in range(26):
        dec = []
        for ch in letters:
            dec.append(chr((ord(ch) - 65 - shift) % 26 + 65))
        c2 = Counter(dec)
        chi = 0.0
        for ch in BACON_26:
            exp = ENGLISH_FREQ[ch] / 100.0 * n
            chi += (c2.get(ch, 0) - exp) ** 2 / exp if exp > 0 else 0.0
        scored.append((shift, chi))
    scored.sort(key=lambda x: x[1])
    return {"n_letters": n, "ic": round(ic, 4), "freq": freq_table, "caesar_top": scored[:5]}


def shift_text(text: str, shift: int) -> str:
    out = []
    for ch in text:
        if ch.isalpha() and ch.isascii():
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base - shift) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


def _chi2_english(text: str) -> float:
    """把 text 的字母频率和英文标准频率比：卡方越小越像英文。"""
    letters = [c.upper() for c in text if c.isalpha() and c.isascii()]
    n = len(letters)
    if n == 0:
        return 1e9
    c = Counter(letters)
    chi = 0.0
    for ch in BACON_26:
        exp = ENGLISH_FREQ[ch] / 100.0 * n
        chi += (c.get(ch, 0) - exp) ** 2 / exp
    return chi


COMMON_BIGRAMS = ("TH", "HE", "IN", "ER", "AN", "RE", "ON", "AT", "EN", "ND", "TI", "ES", "OR", "TE", "OF", "ED",
                  "IS", "IT", "AL", "AR", "ST", "TO", "NT", "NG", "SE", "HA", "AS", "OU", "IO", "LE", "VE", "CO",
                  "ME", "DE", "HI", "RI", "RO", "IC", "NE", "EA", "RA", "CE", "LI", "CH", "LL", "BE", "MA", "SI", "OM", "UR")


def _suspect_score(text: str) -> tuple:
    """排序用：含 flag → 最前；其次英文常见词/高频双字母越多越好；再看字母频率卡方（越小越像英文）。"""
    if FLAG_RE.search(text):
        return (0, 0.0, 0.0)
    words = len(re.findall(r"\b(the|is|this|that|and|of|to|in|it|ok|key|flag|you|for|with|we|are|discovered|hello|world)\b", text, re.I))
    letters = re.sub(r"[^A-Za-z]", "", text).upper()
    bigrams = sum(letters.count(bg) for bg in COMMON_BIGRAMS)
    return (1, -float(words * 5 + bigrams * 2), round(_chi2_english(text), 2))


def emit(a, payload, lines):
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        for ln in lines:
            print(ln)


def main():
    ap = argparse.ArgumentParser(
        description="古典密码：栅栏 / 维吉尼亚 / 培根 / 频率分析（纯标准库）",
        epilog="示例: classical_cipher.py --input LXFOPVEFRNHR --cipher vigenere --key LEMON",
    )
    ap.add_argument("--input", required=True, help="要处理的文本（密文或明文）")
    ap.add_argument("--cipher", choices=["railfence", "vigenere", "bacon", "freq"], default="railfence", help="哪种古典密码（默认 railfence）")
    ap.add_argument("--action", choices=["auto", "encode", "decode"], default="auto", help="auto（默认）：栅栏=爆破解码、维吉尼亚=有 key 就双向解码、培根=解码、freq=频率分析")
    ap.add_argument("--rails", type=int, default=0, help="栅栏栏数；0 = 自动爆破 2..12")
    ap.add_argument("--key", default="", help="维吉尼亚密钥（只取其中字母）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()
    text = a.input

    if a.cipher == "railfence":
        if a.action == "encode":
            if a.rails < 2:
                print("[!] encode 需要 --rails（>=2）", file=sys.stderr)
                return 2
            res = railfence_encode(text, a.rails)
            emit(a, {"ok": True, "cipher": "railfence", "action": "encode", "rails": a.rails, "output": res},
                 ["[栅栏 encode · %d 栏] %s" % (a.rails, res)])
            return 0
        if a.action == "decode" and a.rails >= 2:
            res = railfence_decode(text, a.rails)
            emit(a, {"ok": True, "cipher": "railfence", "action": "decode", "rails": a.rails, "output": res},
                 ["[栅栏 decode · %d 栏] %s" % (a.rails, res)])
            return 0
        # auto 或 rails=0：爆破 2..12 栏
        cands = []
        for r in range(2, min(13, len(text))):
            d = railfence_decode(text, r)
            cands.append((r, d))
        cands.sort(key=lambda x: _suspect_score(x[1]))
        lines = ["[栅栏爆破] 栏数 2..%d 共 %d 条候选（按可疑度排序）：" % (min(12, len(text) - 1), len(cands))]
        for i, (r, d) in enumerate(cands[:10], 1):
            star = "  ★ 含 flag 特征" if FLAG_RE.search(d) else ""
            lines.append("  %2d. [%2d 栏] %s%s" % (i, r, d[:120], star))
        emit(a, {"ok": True, "cipher": "railfence", "action": "brute", "candidates": [{"rails": r, "output": d, "flag_like": bool(FLAG_RE.search(d))} for r, d in cands]}, lines)
        return 0

    if a.cipher == "vigenere":
        if not a.key:
            guess = vigenere_keylen_guess(text)
            lines = ["[维吉尼亚 · 无密钥] 密钥长度估计（重合指数 IC，英文约 0.0667，随机约 0.0385）："]
            for kl, ic in guess[:5]:
                hint = "  ← 最可能" if (kl, ic) == guess[0] else ""
                lines.append("  长度 %2d：IC = %.4f%s" % (kl, ic, hint))
            lines.append("  → 用 --key <密钥> 再跑一次即可解码（会同时试 +key / -key）")
            emit(a, {"ok": True, "cipher": "vigenere", "action": "keylen_guess", "guess": [{"length": kl, "ic": round(ic, 4)} for kl, ic in guess]}, lines)
            return 0
        if a.action == "encode":
            res = vigenere(text, a.key, decrypt=False)
            emit(a, {"ok": True, "cipher": "vigenere", "action": "encode", "key": a.key, "output": res},
                 ["[维吉尼亚 encode · key=%s] %s" % (a.key, res)])
            return 0
        d1 = vigenere(text, a.key, decrypt=True)
        d2 = vigenere(text, a.key, decrypt=False)
        lines = ["[维吉尼亚 · key=%s]" % a.key]
        lines.append("  decode(+key): %s%s" % (d1[:140], "  ★ 含 flag 特征" if FLAG_RE.search(d1) else ""))
        lines.append("  decode(-key): %s%s" % (d2[:140], "  ★ 含 flag 特征" if FLAG_RE.search(d2) else ""))
        emit(a, {"ok": True, "cipher": "vigenere", "action": "decode", "key": a.key, "decrypt_plus": d1, "decrypt_minus": d2}, lines)
        return 0

    if a.cipher == "bacon":
        res = bacon_decode(text)
        lines = ["[培根密码] 共抽出 %d 个 A/B 位（%d 组）：" % (len(_bacon_bits(text)), len(_bacon_bits(text)) // 5)]
        payload = {"ok": True, "cipher": "bacon", "action": "decode", "candidates": []}
        for name, s in res:
            star = "  ★ 含 flag 特征" if FLAG_RE.search(s) else ""
            lines.append("  %s：%s%s" % (name, s or "（无）", star))
            payload["candidates"].append({"table": name, "output": s, "flag_like": bool(FLAG_RE.search(s))})
        if not res:
            lines.append("  （输入里没有足够的 A/B 或 0/1 位）")
        emit(a, payload, lines)
        return 0

    # freq
    r = freq_analysis(text)
    lines = ["[频率分析] 字母数=%d，重合指数 IC=%.4f（英文≈0.0667，随机≈0.0385）" % (r["n_letters"], r["ic"])]
    topfreq = sorted(r["freq"], key=lambda x: -x[1])[:8]
    lines.append("  最高频字母：" + "  ".join("%s=%.1f%%" % (ch, p) for ch, p in topfreq))
    lines.append("  凯撒 26 移位卡方 Top5（卡方越小越像英文）：")
    caesar_top = []
    for shift, chi in r["caesar_top"]:
        dec = shift_text(text, shift)
        star = "  ★ 含 flag 特征" if FLAG_RE.search(dec) else ""
        lines.append("    shift=%2d  chi2=%8.1f  %s%s" % (shift, chi, dec[:100], star))
        caesar_top.append({"shift": shift, "chi2": round(chi, 2), "output": dec})
    payload = {"ok": True, "cipher": "freq", "n_letters": r["n_letters"], "ic": r["ic"],
               "freq": [{"letter": ch, "pct": round(p, 3)} for ch, p in r["freq"]], "caesar_top": caesar_top}
    emit(a, payload, lines)
    return 0


if __name__ == "__main__":
    sys.exit(main())