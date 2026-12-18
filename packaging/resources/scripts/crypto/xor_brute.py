#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""xor_brute.py — XOR 爆破（CTFkit · Crypto 首批 5 个原创示范之一）

三种模式（--mode）：
  single     单字节 XOR：256 个 key 全试，按可读性 + 英文/flag 特征打分取 Top N
  repeating  重复密钥 XOR：给了 --key 就直接解；没给就按汉明距离猜密钥长度（前 3 个候选），
             逐列做单字节爆破拼密钥，再按整段文本打分取 Top N
  known      已知明文（--key 填已知明文片段，如 "flag{"）：key_stream = data ⊕ crib，
             能识别出周期就还原完整密钥并解全部数据

输入格式（--encoding）：hex（默认）/ base64 / text

用法示例：
    python scripts/crypto/xor_brute.py --data 252327272622343c6c785e --encoding hex --mode single
    python scripts/crypto/xor_brute.py --data <hex> --mode repeating
    python scripts/crypto/xor_brute.py --data <hex> --mode repeating --key SECRET
    python scripts/crypto/xor_brute.py --data <hex> --mode known --key "flag{"
    python scripts/crypto/xor_brute.py --data <hex> --mode single --json
"""
import argparse
import base64
import itertools
import json
import math
import re
import sys
from collections import Counter

FLAG_RE = re.compile(rb"(flag|ctf|ctfshow|isctf|jxq|nssctf|hitcon|actf)\{[^}\r\n]{1,120}\}", re.I)
COMMON = [b"the", b" is ", b"and", b"ing", b"ion", b"ent", b"for", b"you", b"key", b"pass", b"xor", b"this", b"that"]

# 单列打分用的字符频率表（英文 + 空格/常见标点，单位 %）；按字节取对数似然求和，越大越像正常文本。
# 注意：花括号/下划线按 CTF 文本（flag{...}）的常见程度给权重，不按普通英文的 0.1% 给，否则短 flag 列会被判低分。
CHAR_FREQ = {
    ' ': 18.0, 'E': 10.2, 'T': 7.5, 'A': 6.5, 'O': 6.2, 'I': 5.7, 'N': 5.7, 'S': 5.3, 'H': 4.9, 'R': 4.8,
    'D': 3.5, 'L': 3.3, 'C': 2.2, 'U': 2.3, 'M': 2.0, 'W': 1.7, 'F': 1.8, 'G': 1.6, 'Y': 1.6, 'P': 1.5,
    'B': 1.2, 'V': 0.8, 'K': 0.6, 'X': 0.15, 'J': 0.1, 'Q': 0.1, 'Z': 0.07, '.': 1.0, ',': 1.0, "'": 0.5,
    '"': 0.3, '-': 0.6, '!': 0.1, '?': 0.1, ':': 0.1, ';': 0.1, '\n': 0.5, '_': 2.0, '{': 1.2, '}': 1.2,
}
for _d in "0123456789":
    CHAR_FREQ[_d] = 0.3
_LOG_FREQ = {k: math.log(v / 100.0) for k, v in CHAR_FREQ.items()}
_LOG_UNKNOWN = math.log(0.0005)


def _logp_byte(b: int) -> float:
    if 97 <= b <= 122:  # 小写按大写查表
        b -= 32
    return _LOG_FREQ.get(chr(b), _LOG_UNKNOWN)


def score_col(dec: bytes) -> float:
    """逐字节对数似然求和：用来在某一列上挑最像英文的 XOR 密钥字节。"""
    return sum(_logp_byte(b) for b in dec)


def show_bytes(b: bytes, limit: int = 140):
    """尽量以可读文本展示；不可打印的字节转成 \\xNN。"""
    try:
        s = b.decode("utf-8")
        if all(c.isprintable() or c in "\r\n\t" for c in s):
            return s[:limit]
    except UnicodeDecodeError:
        pass
    out, run = [], []
    for x in b:
        if 32 <= x < 127:
            run.append(chr(x))
        else:
            if run:
                out.append("".join(run)); run = []
            out.append("\\x%02x" % x)
    if run:
        out.append("".join(run))
    s = "".join(out)
    return s[:limit] + ("…" if len(s) > limit else "")


def score(data: bytes) -> float:
    """越大越像有意义文本：可打印比例 + 英文高频三连词 + flag 特征暴击。"""
    if not data:
        return -1e9
    sc = 0.0
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    sc += 3.0 * printable / len(data)
    low = data.lower()
    for w in COMMON:
        sc += 0.8 * low.count(w)
    if FLAG_RE.search(data):
        sc += 30.0
    for ch in (b"{", b"}", b"_"):
        sc += 0.3 * data.count(ch)
    return sc


def xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def guess_key_lengths(data: bytes, max_len: int = 16):
    """按「归一化汉明距离」给 2..max_len 的密钥长度打分，返回 [(keylen, distance)] 升序。"""
    res = []
    for kl in range(2, min(max_len, max(2, len(data) // 2)) + 1):
        blocks = [data[i:i + kl] for i in range(0, len(data) - kl + 1, kl)][:8]
        if len(blocks) < 2:
            continue
        pairs = [(blocks[i], blocks[i + 1]) for i in range(len(blocks) - 1)]
        dist = sum(hamming(a, b) for a, b in pairs) / (len(pairs) * kl)
        res.append((kl, dist))
    res.sort(key=lambda x: x[1])
    return res


def break_single(data: bytes, top: int = 5):
    cands = []
    for k in range(256):
        dec = xor_bytes(data, bytes([k]))
        cands.append((score(dec), k, dec))
    cands.sort(key=lambda x: -x[0])
    return cands[:top]


def break_repeating(data: bytes, max_key_len: int = 16, top: int = 5):
    """重复密钥自动爆破：
    候选密钥长度 = 汉明距离前 5 + 小长度 2..6（去重）；
    每列用字符对数似然打分取前 M 个候选密钥字节（kl<=4 → 10 个；kl<=8 → 4 个；更长 → 只取第 1 个），
    枚举组合（kl<=4 时最多 10^4 种）解出整段，用整体文本分（含 flag 特征暴击）排序。
    """
    lengths = guess_key_lengths(data, max_key_len)
    cand_len = []
    for kl in [k for k, _ in lengths[:5]] + list(range(2, 7)):
        if 2 <= kl <= max_key_len and kl < len(data) and kl not in cand_len:
            cand_len.append(kl)
    results, seen = [], set()
    for kl in cand_len:
        cols = []
        for col in range(kl):
            column = data[col::kl]
            scored = sorted(((score_col(bytes(b ^ k for b in column)), k) for k in range(256)), key=lambda x: -x[0])
            m = 10 if kl <= 4 else (4 if kl <= 8 else 1)
            cols.append([k for _s, k in scored[:m]])
        best_for_len = []
        for combo in itertools.product(*cols):
            kb = bytes(combo)
            dec = xor_bytes(data, kb)
            if dec in seen:
                continue
            seen.add(dec)
            best_for_len.append((score(dec), kb, dec))
        best_for_len.sort(key=lambda x: -x[0])
        results.extend(best_for_len[:1])
    # 把「直接对整段做单字节」的情况也并进来兜底
    best_single = break_single(data, 1)[0]
    if best_single[0] > 0 and best_single[2] not in seen:
        results.append((best_single[0], bytes([best_single[1]]), best_single[2]))
    results.sort(key=lambda x: -x[0])
    return results[:top], lengths


def key_repr(kb: bytes) -> str:
    try:
        s = kb.decode("utf-8")
        if all(c.isprintable() for c in s):
            return "%r（hex: %s）" % (s, kb.hex())
    except UnicodeDecodeError:
        pass
    return "hex: %s" % kb.hex()


def parse_data(text: str, enc: str) -> bytes:
    if enc == "hex":
        return bytes.fromhex(re.sub(r"\s+", "", text))
    if enc == "base64":
        s = text.strip()
        return base64.b64decode(s + "=" * (-len(s) % 4))
    return text.encode("utf-8")


def emit(a, payload, lines):
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        for ln in lines:
            print(ln)


def main():
    ap = argparse.ArgumentParser(
        description="XOR 爆破：单字节 256 全试 / 重复密钥自动猜长度逐列破 / 已知明文推密钥",
        epilog="示例: xor_brute.py --data 252327272622343c6c785e --encoding hex --mode single",
    )
    ap.add_argument("--data", required=True, help="XOR 后的数据（默认按 hex 读，见 --encoding）")
    ap.add_argument("--encoding", choices=["hex", "base64", "text"], default="hex", help="--data 的格式（默认 hex）")
    ap.add_argument("--mode", choices=["single", "repeating", "known"], default="single", help="爆破模式（默认 single）")
    ap.add_argument("--key", default="", help="repeating：直接给的密钥文本；known：已知明文片段（如 flag{）")
    ap.add_argument("--max-key-len", type=int, default=16, help="repeating 自动爆破时的最大密钥长度（默认 16）")
    ap.add_argument("--top", type=int, default=5, help="输出前 N 个候选（默认 5）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    try:
        data = parse_data(a.data, a.encoding)
    except Exception as ex:
        print("[!] --data 解析失败（%s）：%s" % (a.encoding, ex), file=sys.stderr)
        return 2
    if not data:
        print("[!] 数据为空", file=sys.stderr)
        return 2

    lines = ["[输入] %d 字节（%s）" % (len(data), a.encoding)]
    payload = {"ok": True, "mode": a.mode, "input_bytes": len(data)}

    if a.mode == "single":
        cands = break_single(data, a.top)
        lines.append("[单字节 XOR] 256 个 key 的前 %d 名：" % len(cands))
        rows = []
        for i, (sc, k, dec) in enumerate(cands, 1):
            star = "  ★ 含 flag 特征" if FLAG_RE.search(dec) else ""
            kc = chr(k) if 32 <= k < 127 else "."
            lines.append("  %2d. key=0x%02x (%s)  score=%6.2f  %s%s" % (i, k, kc, sc, show_bytes(dec), star))
            rows.append({"key_hex": "%02x" % k, "key_char": kc, "score": round(sc, 2), "text": show_bytes(dec), "flag_like": bool(FLAG_RE.search(dec))})
        payload["candidates"] = rows
        emit(a, payload, lines)
        return 0

    if a.mode == "repeating":
        if a.key:
            kb = a.key.encode("utf-8")
            dec = xor_bytes(data, kb)
            lines.append("[重复密钥 XOR · 指定 key=%s]" % key_repr(kb))
            lines.append("  明文: %s%s" % (show_bytes(dec, 300), "  ★ 含 flag 特征" if FLAG_RE.search(dec) else ""))
            payload.update({"key_hex": kb.hex(), "text": show_bytes(dec, 300), "flag_like": bool(FLAG_RE.search(dec))})
            emit(a, payload, lines)
            return 0
        cands, lengths = break_repeating(data, a.max_key_len, a.top)
        lines.append("[重复密钥 XOR · 自动] 密钥长度汉明距离前三：%s" % ", ".join("%d(%.2f)" % x for x in lengths[:3]))
        rows = []
        for i, (sc, kb, dec) in enumerate(cands, 1):
            star = "  ★ 含 flag 特征" if FLAG_RE.search(dec) else ""
            lines.append("  %2d. key=%s  score=%6.2f" % (i, key_repr(kb), sc))
            lines.append("      明文: %s%s" % (show_bytes(dec), star))
            rows.append({"key_hex": kb.hex(), "score": round(sc, 2), "text": show_bytes(dec), "flag_like": bool(FLAG_RE.search(dec))})
        payload["candidates"] = rows
        emit(a, payload, lines)
        return 0

    # known
    if not a.key:
        print("[!] known 模式需要 --key 填已知明文片段（如 flag{）", file=sys.stderr)
        return 2
    crib = a.key.encode("utf-8")
    if len(crib) > len(data):
        print("[!] 已知明文比数据还长", file=sys.stderr)
        return 2
    ks = xor_bytes(data[:len(crib)], crib)
    period = 0
    for pd in range(1, len(ks) + 1):
        if all(ks[i] == ks[i % pd] for i in range(len(ks))):
            period = pd
            break
    if period and period <= 16:
        full_key = ks[:period]
        dec = xor_bytes(data, full_key)
        lines.append("[已知明文 XOR] key_stream = %s → 周期 %d，还原完整密钥 %s" % (ks.hex(), period, key_repr(full_key)))
        lines.append("  明文: %s%s" % (show_bytes(dec, 300), "  ★ 含 flag 特征" if FLAG_RE.search(dec) else ""))
        payload.update({"key_hex": full_key.hex(), "period": period, "text": show_bytes(dec, 300), "flag_like": bool(FLAG_RE.search(dec))})
    else:
        partial = xor_bytes(data, ks)
        lines.append("[已知明文 XOR] key_stream(前 %d 字节) = %s（未识别出 ≤16 的周期）" % (len(ks), ks.hex()))
        lines.append("  用该前缀流能解出的开头: %s" % show_bytes(partial, 200))
        payload.update({"key_hex": ks.hex(), "period": None, "text": show_bytes(partial, 200), "flag_like": bool(FLAG_RE.search(partial))})
    emit(a, payload, lines)
    return 0


if __name__ == "__main__":
    sys.exit(main())