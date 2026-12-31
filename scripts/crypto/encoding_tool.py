#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""encoding_tool.py — 编码全家桶（CTFkit · Crypto 首批 5 个原创示范之一）

支持：Base64 / Base32 / Base58 / Base85 / Hex / URL / 摩斯电码 / ROT13 / 凯撒移位。
只依赖 Python 标准库；纯本地离线。

用法示例：
    python scripts/crypto/encoding_tool.py --input "ZmxhZ3t0ZXN0fQ=="
    python scripts/crypto/encoding_tool.py --input "flag{test}" --mode encode --codec base64
    python scripts/crypto/encoding_tool.py --input ".... . .-.. .-.. --- / .-- --- .-. .-.. -.." --codec morse
    python scripts/crypto/encoding_tool.py --input "hello" --mode encode --codec caesar --shift 3
    python scripts/crypto/encoding_tool.py --input "flag{test}" --mode encode --codec base58 --json

自动模式（默认 --mode auto）会识别常见编码并「剥洋葱」多层：每解出一层，如果结果仍然像编码就继续解，最多 3 层；
结果里出现 flag{...} / ctf{...} 之类特征的候选排最前。
"""
import argparse
import base64
import json
import re
import sys
import urllib.parse

FLAG_RE = re.compile(r"(picoctf|sun|flag|ctf|ctfshow|isctf|jxq|nssctf|hitcon|actf)\{[^{}\r\n]{1,200}\}", re.I)
COMMON_TRIGRAMS = (
    "the", "and", "ing", "her", "hat", "his", "tha", "ere", "for", "ent",
    "ion", "ter", "was", "you", "ith", "ver", "all", "wit", "thi", "tio",
    "eve", "ery", "not", "are", "but", "can", "had", "one", "our", "out",
    "day", "get", "has", "him", "how", "man", "new", "now", "old", "see",
    "two", "way", "who", "boy", "did", "its", "let", "put", "say", "she",
)

MORSE = {
    'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.', 'F': '..-.', 'G': '--.', 'H': '....',
    'I': '..', 'J': '.---', 'K': '-.-', 'L': '.-..', 'M': '--', 'N': '-.', 'O': '---', 'P': '.--.',
    'Q': '--.-', 'R': '.-.', 'S': '...', 'T': '-', 'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-',
    'Y': '-.--', 'Z': '--..',
    '0': '-----', '1': '.----', '2': '..---', '3': '...--', '4': '....-',
    '5': '.....', '6': '-....', '7': '--...', '8': '---..', '9': '----.',
    '.': '.-.-.-', ',': '--..--', '?': '..--..', "'": '.----.', '!': '-.-.--', '/': '-..-.',
    '(': '-.--.', ')': '-.--.-', '&': '.-...', ':': '---...', ';': '-.-.-.', '=': '-...-',
    '+': '.-.-.', '-': '-....-', '_': '..--.-', '"': '.-..-.', '$': '...-..-', '@': '.--.-.',
}
MORSE_REV = {v: k for k, v in MORSE.items()}
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ROT13_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)


# ---------------------------------------------------------------- 基础编解码
def b58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = []
    while n > 0:
        n, r = divmod(n, 58)
        out.append(B58_ALPHABET[r])
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + "".join(reversed(out))


def b58_decode(s: str) -> bytes:
    n = 0
    for ch in s:
        idx = B58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError("非法 base58 字符: %r" % ch)
        n = n * 58 + idx
    pad = len(s) - len(s.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * pad + body


def morse_encode(text: str) -> str:
    words = text.upper().split(" ")
    out_words = []
    for w in words:
        letters = []
        for ch in w:
            if ch not in MORSE:
                raise ValueError("摩斯不支持的字符: %r" % ch)
            letters.append(MORSE[ch])
        out_words.append(" ".join(letters))
    return " / ".join(out_words)


def morse_decode(text: str) -> str:
    parts = re.split(r"\s*/\s*", text.strip())
    out = []
    for part in parts:
        toks = part.split()
        if not toks:
            out.append(" ")
            continue
        letters = []
        for t in toks:
            if t not in MORSE_REV:
                raise ValueError("未知摩斯码: %r" % t)
            letters.append(MORSE_REV[t])
        out.append("".join(letters))
    return " ".join(out).strip()


def caesar(text: str, shift: int) -> str:
    out = []
    for ch in text:
        o = ord(ch)
        if 65 <= o <= 90:
            out.append(chr((o - 65 + shift) % 26 + 65))
        elif 97 <= o <= 122:
            out.append(chr((o - 97 + shift) % 26 + 97))
        else:
            out.append(ch)
    return "".join(out)


def is_printable_text(s: str) -> bool:
    if not s:
        return False
    return all(ch.isprintable() or ch in "\r\n\t" for ch in s)


def _bytes_to_text(b: bytes):
    """字节转文本：优先 UTF-8；失败再试 GBK；都不行返回 None。"""
    for enc in ("utf-8", "gbk"):
        try:
            t = b.decode(enc)
            if is_printable_text(t):
                return t
        except UnicodeDecodeError:
            pass
    return None


# ---------------------------------------------------------------- 编码（文本 → 编码串）
def do_encode(codec: str, text: str, shift: int) -> str:
    data = text.encode("utf-8")
    if codec == "base64":
        return base64.b64encode(data).decode("ascii")
    if codec == "base32":
        return base64.b32encode(data).decode("ascii")
    if codec == "base58":
        return b58_encode(data)
    if codec == "base85":
        return base64.b85encode(data).decode("ascii")
    if codec == "hex":
        return data.hex()
    if codec == "url":
        return urllib.parse.quote(text, safe="")
    if codec == "morse":
        return morse_encode(text)
    if codec == "rot13":
        return text.translate(ROT13_TABLE)
    if codec == "caesar":
        return caesar(text, shift)
    raise ValueError("不支持的编码: %s" % codec)


# ---------------------------------------------------------------- 解码（编码串 → 文本）
def do_decode(codec: str, text: str, shift: int) -> str:
    if codec == "base64":
        s = text.strip()
        s += "=" * (-len(s) % 4)
        if "-" in s or "_" in s:
            raw = base64.urlsafe_b64decode(s)
        else:
            raw = base64.b64decode(s, validate=True)
        t = _bytes_to_text(raw)
        if t is None:
            raise ValueError("base64 解出来不是可打印文本（可能是二进制）")
        return t
    if codec == "base32":
        s = text.strip().upper()
        s += "=" * (-len(s) % 8)
        t = _bytes_to_text(base64.b32decode(s))
        if t is None:
            raise ValueError("base32 解出来不是可打印文本")
        return t
    if codec == "base58":
        t = _bytes_to_text(b58_decode(text.strip()))
        if t is None:
            raise ValueError("base58 解出来不是可打印文本")
        return t
    if codec == "base85":
        t = _bytes_to_text(base64.b85decode(text.strip()))
        if t is None:
            raise ValueError("base85 解出来不是可打印文本")
        return t
    if codec == "hex":
        s = re.sub(r"\s+", "", text)
        t = _bytes_to_text(bytes.fromhex(s))
        if t is None:
            raise ValueError("hex 解出来不是可打印文本")
        return t
    if codec == "url":
        return urllib.parse.unquote(text)
    if codec == "morse":
        return morse_decode(text)
    if codec == "rot13":
        return text.translate(ROT13_TABLE)
    if codec == "caesar":
        return caesar(text, -shift)
    raise ValueError("不支持的编码: %s" % codec)


# ---------------------------------------------------------------- 自动识别
def _english_trigram_score(s: str) -> int:
    low = s.lower()
    return sum(low.count(t) for t in COMMON_TRIGRAMS)


def _flag_wrapper_candidates(st: str):
    """flag 外壳内的凯撒密文：保留 picoCTF{...} 外壳，只对花括号内做移位爆破。

    只在花括号内是纯字母且足够长、且某一移位明显比原串更像英文时返回最佳候选，
    避免把普通明文 flag 误移位；返回 [(codec, wrapped_flag)]。
    """
    m = re.fullmatch(r"([A-Za-z][A-Za-z0-9_]{0,15})\{([^{}\r\n]+)\}", st)
    if not m or not FLAG_RE.fullmatch(st):
        return []
    prefix, inner = m.group(1), m.group(2)
    if not (inner.isascii() and inner.isalpha() and len(inner) >= 12):
        return []
    base = _english_trigram_score(inner)
    best_score, best_shift, best_inner = base, 0, inner
    for shift in range(1, 26):
        cand = caesar(inner, -shift)
        sc = _english_trigram_score(cand)
        if sc > best_score:
            best_score, best_shift, best_inner = sc, shift, cand
    if best_shift != 0 and best_score > base:
        return [("caesar", "%s{%s}" % (prefix, best_inner))]
    return []


def _candidates_for(s: str):
    """对一段文本尝试所有「看起来可能」的解码，产出 (codec, 解码结果)。"""
    st = s.strip()
    out = []

    def add(codec, fn):
        try:
            r = fn()
        except Exception:
            return
        if isinstance(r, bytes):
            r = _bytes_to_text(r)
        if r and r != s and is_printable_text(r):
            out.append((codec, r))

    # hex
    if len(st) >= 4 and len(st) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", st):
        add("hex", lambda: bytes.fromhex(st))
    # url
    if "%" in st:
        add("url", lambda: urllib.parse.unquote(st))
    # base64 / urlsafe base64
    if len(st) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", st):
        def _b64():
            padded = st + "=" * (-len(st) % 4)
            if "-" in padded or "_" in padded:
                return base64.urlsafe_b64decode(padded)
            return base64.b64decode(padded)

        add("base64", _b64)
    # base32
    if len(st) >= 8 and re.fullmatch(r"[A-Z2-7=]+", st.upper()):
        add("base32", lambda: base64.b32decode(st.upper() + "=" * (-len(st) % 8)))
    # base85
    if len(st) >= 5 and all(33 <= ord(c) <= 117 for c in st):
        add("base85", lambda: base64.b85decode(st))
    # base58
    if len(st) >= 4 and all(c in B58_ALPHABET for c in st):
        add("base58", lambda: b58_decode(st))
    # 摩斯
    if st and set(st) <= set(".- /|\t\n"):
        add("morse", lambda: morse_decode(st))
    # rot13（只要含字母就列出来，但排在后面）
    if re.search(r"[A-Za-z]", st):
        add("rot13", lambda: st.translate(ROT13_TABLE))
    # flag 外壳内凯撒密文：保留 flag 前缀，只移位花括号内字母并挑最像英文的候选
    for codec, r in _flag_wrapper_candidates(st):
        if r != s and is_printable_text(r):
            out.append((codec, r))
    return out


def auto_decode(text: str, max_depth: int = 3, max_results: int = 60):
    """剥洋葱式自动解码：最多 max_depth 层；返回 [(depth, codec, result)]。"""
    results = []
    seen = {text}
    frontier = [text]
    for depth in range(1, max_depth + 1):
        nxt = []
        for cur in frontier:
            for codec, res in _candidates_for(cur):
                if res not in seen:
                    seen.add(res)
                    results.append((depth, codec, res))
                    nxt.append(res)
                    if len(results) >= max_results:
                        return results
        frontier = nxt
        if not frontier:
            break
    return results


def _score_candidate(codec: str, text: str) -> tuple:
    has_flag = bool(FLAG_RE.search(text))
    # 含花括号 / 常见英文单词的加分
    bonus = 0
    if re.search(r"[A-Za-z0-9_]{2,}\{[^}]+\}", text):
        bonus += 2
    if re.search(r"(the|is|ok|key|pass|hello|secret)", text, re.I):
        bonus += 1
    if codec == "rot13":
        bonus -= 1
    return (0 if has_flag else 1, -bonus, -len(text))


# ---------------------------------------------------------------- 输出
def emit(a, payload: dict, lines):
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        for ln in lines:
            print(ln)


def main():
    ap = argparse.ArgumentParser(
        description="编码全家桶：Base64/32/58/85、Hex、URL、摩斯、ROT13、凯撒（自动剥多层）",
        epilog="示例: encoding_tool.py --input ZmxhZ3t0ZXN0fQ==  |  --input flag{test} --mode encode --codec base64",
    )
    ap.add_argument("--input", required=True, help="要处理的内容（编码串或原文）")
    ap.add_argument("--mode", choices=["auto", "encode", "decode"], default="auto", help="auto=自动识别解码（默认）；encode=按 --codec 编码；decode=按 --codec 解码")
    ap.add_argument("--codec", default="auto",
                    help="编码方式：auto/base64/base32/base58/base85/hex/url/morse/rot13/caesar（encode/decode 时必填）")
    ap.add_argument("--shift", type=int, default=3, help="凯撒移位量（默认 3；ROT13 请直接选 rot13）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if a.mode == "auto":
        cands = auto_decode(a.input)
        cands.sort(key=lambda x: _score_candidate(x[1], x[2]))
        shown = cands[:20]
        lines = ["[输入] %s" % a.input, "[自动解码] 共 %d 条候选（按可疑度排序，最多显示 20 条）：" % len(cands)]
        if not cands:
            lines.append("  （没有识别出常见编码。可试试 --mode decode --codec <编码名> 手动指定）")
        for i, (depth, codec, res) in enumerate(shown, 1):
            star = "  ★ 含 flag 特征" if FLAG_RE.search(res) else ""
            preview = res if len(res) <= 160 else res[:160] + "…"
            lines.append("  %2d. [%d层 %-7s] %s%s" % (i, depth, codec, preview, star))
        emit(a, {"ok": True, "mode": "auto", "input": a.input,
                 "candidates": [{"depth": d, "codec": c, "output": r, "flag_like": bool(FLAG_RE.search(r))} for d, c, r in shown]}, lines)
        return 0

    if a.codec == "auto":
        print("[!] encode/decode 模式需要 --codec 指定编码方式", file=sys.stderr)
        return 2
    try:
        if a.mode == "encode":
            res = do_encode(a.codec, a.input, a.shift)
        else:
            res = do_decode(a.codec, a.input, a.shift)
    except Exception as e:
        emit(a, {"ok": False, "error": str(e)}, ["[!] %s 失败：%s" % (a.mode, e)])
        return 2
    lines = ["[%s · %s] %s" % (a.mode, a.codec, res)]
    if FLAG_RE.search(res):
        lines.append("[★] 结果里含 flag 特征")
    emit(a, {"ok": True, "mode": a.mode, "codec": a.codec, "input": a.input, "output": res}, lines)
    return 0


if __name__ == "__main__":
    sys.exit(main())