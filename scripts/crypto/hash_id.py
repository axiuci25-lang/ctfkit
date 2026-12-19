#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hash_id.py — 哈希识别（CTFkit · Crypto 首批 5 个原创示范之一）

按「长度 + 字符集 + 前缀」识别常见哈希类型，并可用 --wordlist 现场校验（本地字典比对，不联网；
不传 --wordlist 时默认自动使用内置弱口令字典 scripts/dicts/passwords.txt，--no-builtin 可关闭）：
  MD5 / NTLM / MD4 / SHA1 / SHA224 / SHA256 / SHA384 / SHA512 / SHA3 系列 / BLAKE2s / BLAKE2b / RIPEMD160
  MySQL 4.1+（* 开头 41 位）/ md5crypt($1$) / sha256crypt($5$) / sha512crypt($6$) / bcrypt($2a$/$2b$/$2y$，只识别不校验）
  Base64 形态的 MD5 / SHA1 / SHA256（自动解码成 hex 再识别）
只用 Python 标准库（NTLM 的 MD4 是纯 Python 实现）。

用法示例：
    python scripts/crypto/hash_id.py --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist password,admin,123456
    python scripts/crypto/hash_id.py --hash "8846F7EAEE8FB117AD06BDD830B7586C" --wordlist password
    python scripts/crypto/hash_id.py --hash "Xr4ilOzQ4PCOq3aQ0qbuaQ=="
    python scripts/crypto/hash_id.py --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist password --json
"""
import argparse
import base64
import hashlib
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _dicts

FLAG_RE = re.compile(r"(flag|ctf|ctfshow|isctf|jxq|nssctf|hitcon|actf)\{[^}\r\n]{1,200}\}", re.I)


# ---------------------------------------------------------------- 纯 Python MD4（NTLM 需要）
def md4(data: bytes) -> bytes:
    def rol(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    ml = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += ml.to_bytes(8, "little")

    A, B, C, D = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    order2 = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]
    order3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
    for off in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[off:off + 64])
        AA, BB, CC, DD = A, B, C, D
        # Round 1
        for i in range(16):
            k = X[i]
            if i % 4 == 0:
                A = rol((A + ((B & C) | (~B & D)) + k) & 0xFFFFFFFF, 3)
            elif i % 4 == 1:
                D = rol((D + ((A & B) | (~A & C)) + k) & 0xFFFFFFFF, 7)
            elif i % 4 == 2:
                C = rol((C + ((D & A) | (~D & B)) + k) & 0xFFFFFFFF, 11)
            else:
                B = rol((B + ((C & D) | (~C & A)) + k) & 0xFFFFFFFF, 19)
        # Round 2
        K2 = 0x5A827999
        shifts2 = [3, 5, 9, 13]
        for i in range(16):
            k = X[order2[i]] + K2
            if i % 4 == 0:
                A = rol((A + ((B & C) | (B & D) | (C & D)) + k) & 0xFFFFFFFF, shifts2[0])
            elif i % 4 == 1:
                D = rol((D + ((A & B) | (A & C) | (B & C)) + k) & 0xFFFFFFFF, shifts2[1])
            elif i % 4 == 2:
                C = rol((C + ((D & A) | (D & B) | (A & B)) + k) & 0xFFFFFFFF, shifts2[2])
            else:
                B = rol((B + ((C & D) | (C & A) | (D & A)) + k) & 0xFFFFFFFF, shifts2[3])
        # Round 3
        K3 = 0x6ED9EBA1
        shifts3 = [3, 9, 11, 15]
        for i in range(16):
            k = X[order3[i]] + K3
            if i % 4 == 0:
                A = rol((A + (B ^ C ^ D) + k) & 0xFFFFFFFF, shifts3[0])
            elif i % 4 == 1:
                D = rol((D + (A ^ B ^ C) + k) & 0xFFFFFFFF, shifts3[1])
            elif i % 4 == 2:
                C = rol((C + (D ^ A ^ B) + k) & 0xFFFFFFFF, shifts3[2])
            else:
                B = rol((B + (C ^ D ^ A) + k) & 0xFFFFFFFF, shifts3[3])
        A = (A + AA) & 0xFFFFFFFF
        B = (B + BB) & 0xFFFFFFFF
        C = (C + CC) & 0xFFFFFFFF
        D = (D + DD) & 0xFFFFFFFF
    return struct.pack("<4I", A, B, C, D)


def _digest(algo: str, pw_bytes: bytes) -> bytes:
    if algo == "md4":
        return md4(pw_bytes)
    if algo == "ntlm":
        return md4(pw_bytes.decode("utf-8", "ignore").encode("utf-16-le"))
    if algo == "mysql5":
        return b"*" + hashlib.sha1(hashlib.sha1(pw_bytes).digest()).hexdigest().upper().encode("ascii")
    h = hashlib.new(algo)
    h.update(pw_bytes)
    return h.digest()


VERIFIABLE = {"md5", "ntlm", "md4", "sha1", "sha224", "sha256", "sha384", "sha512",
              "sha3_256", "sha3_384", "sha3_512", "blake2s", "blake2b", "ripemd160", "mysql5"}

HEX_CANDIDATES = {
    16: [("MySQL323（老式 16 位 hex，只识别不校验）", None)],
    32: [("MD5", "md5"), ("NTLM", "ntlm"), ("MD4", "md4")],
    40: [("SHA1", "sha1"), ("RIPEMD160", "ripemd160"), ("MySQL5（应带 * 前缀，见下）", None)],
    56: [("SHA224", "sha224")],
    64: [("SHA256", "sha256"), ("SHA3-256", "sha3_256"), ("BLAKE2s-256", "blake2s")],
    96: [("SHA384", "sha384"), ("SHA3-384", "sha3_384")],
    128: [("SHA512", "sha512"), ("SHA3-512", "sha3_512"), ("BLAKE2b-512", "blake2b")],
}


def identify(s: str):
    """返回 (target_hex_or_None, [(显示名, algo_key_or_None, 是否可校验)], 备注行列表)。"""
    s = s.strip()
    notes = []
    if re.fullmatch(r"\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}", s):
        return None, [("bcrypt（$2a/$2b/$2y，只识别不校验）", None, False)], ["bcrypt 很慢，校验请用 hashcat -m 3200 / john"]
    if s.startswith("$1$"):
        return None, [("md5crypt（$1$，只识别不校验）", None, False)], ["md5crypt 校验可用 openssl passwd -1 -salt <salt> <密码>"]
    if s.startswith("$5$"):
        return None, [("sha256crypt（$5$，只识别不校验）", None, False)], []
    if s.startswith("$6$"):
        return None, [("sha512crypt（$6$，只识别不校验）", None, False)], []
    if s.startswith("*") and len(s) == 41 and re.fullmatch(r"\*[0-9A-Fa-f]{40}", s):
        return s.upper(), [("MySQL 4.1+ PASSWORD()（带 * 的 41 位）", "mysql5", True)], []

    if re.fullmatch(r"[0-9a-fA-F]+", s):
        cands = HEX_CANDIDATES.get(len(s))
        if not cands:
            return s.lower(), [], ["十六进制长度 %d 不在常见哈希长度表里（16/32/40/56/64/96/128）" % len(s)]
        return s.lower(), [(name, algo, algo is not None) for name, algo in cands], notes

    # Base64 形态：解码成 hex 后再识别
    if re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", s) and len(s) >= 16:
        try:
            raw = base64.b64decode(s.replace("-", "+").replace("_", "/") + "=" * (-len(s) % 4))
            hex_len = len(raw) * 2
            if len(raw) in HEX_CANDIDATES or hex_len in HEX_CANDIDATES:
                cands = [(name + "（Base64 形态）", algo, algo is not None) for name, algo in HEX_CANDIDATES.get(hex_len, []) if algo]
                if cands:
                    return raw.hex(), cands, ["输入是 Base64 形态：已解码为 %d 字节 → %s" % (len(raw), raw.hex())]
        except Exception:
            pass
    return None, [], ["无法识别的哈希形态（既不是 hex，也不是常见带盐格式）"]


def emit(a, payload, lines):
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        for ln in lines:
            print(ln)


def main():
    ap = argparse.ArgumentParser(
        description="哈希识别：按长度/字符集/前缀判断类型，可用本地词表现场校验",
        epilog="示例: hash_id.py --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist password,admin",
    )
    ap.add_argument("--hash", required=True, help="待识别的哈希串")
    ap.add_argument("--wordlist", default="", help="本地候选词表（逗号或空格分隔）；不传时默认自动使用内置弱口令字典")
    ap.add_argument("--no-builtin", action="store_true", help="禁用内置弱口令字典（只用心传入的 --wordlist，或只识别不校验）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    target_hex, cands, notes = identify(a.hash)
    lines = ["[输入] %s（长度 %d）" % (a.hash.strip(), len(a.hash.strip()))]
    payload = {"ok": True, "hash": a.hash.strip(), "length": len(a.hash.strip()), "candidates": [], "cracked": [], "notes": notes}

    if cands:
        lines.append("[可能类型] " + " / ".join(name for name, _, _ in cands))
    for name, algo, can_verify in cands:
        payload["candidates"].append({"name": name, "algo": algo, "verifiable": can_verify})
    for n in notes:
        lines.append("[注] " + n)

    # 词表校验：自定义 --wordlist 优先；没给时默认自动用内置弱口令字典（--no-builtin 可关闭）
    words = [w for w in re.split(r"[,\s]+", a.wordlist.strip()) if w]
    dict_source = "custom" if words else "none"
    if not words and not a.no_builtin and target_hex:
        words = _dicts.load_passwords()
        if words:
            dict_source = "builtin"
    payload["dict"] = {"source": dict_source, "words": len(words)}
    if words and target_hex:
        lines.append("[校验] 词表 %d 个词（%s）× 可校验算法 %d 个：" % (
            len(words), _dicts.source_label(dict_source), sum(1 for _, al, v in cands if v)))
        cracked = []
        for name, algo, can_verify in cands:
            if not can_verify or algo not in VERIFIABLE:
                continue
            for w in words:
                try:
                    d = _digest(algo, w.encode("utf-8"))
                except Exception:
                    continue
                dhex = d.decode("ascii") if algo == "mysql5" else d.hex()
                if dhex.lower() == target_hex.lower():
                    cracked.append({"algo": algo, "name": name, "word": w})
                    lines.append("  ✔ 命中：%s(%r) = %s" % (name, w, a.hash.strip()))
        if not cracked:
            lines.append("  ✘ 词表里没有匹配（可能不是这些算法，或词不在表里）")
        for c in cracked:
            if FLAG_RE.search(c["word"]):
                lines.append("  ★ 明文里含 flag 特征")
        payload["cracked"] = cracked
    elif words and not target_hex:
        lines.append("[校验] 这种格式本工具不做校验（见上方备注）")
    elif a.no_builtin and target_hex:
        _hint = "已禁用内置字典且没给 --wordlist，跳过现场校验"
        lines.append("[提示] " + _hint)
        payload["notes"].append(_hint)
    else:
        lines.append("[提示] 想现场校验可加 --wordlist password,admin,123456（逗号分隔）；不传则默认用内置弱口令字典")

    emit(a, payload, lines)
    return 0


if __name__ == "__main__":
    sys.exit(main())