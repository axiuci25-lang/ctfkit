#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""base_variants.py — Base 家族变体 + Base64 隐写提取（CTFkit · Crypto 扩展原创）

支持：Base64 / Base64URL / Base32 / Base32hex / Base58(比特币字母表) / Base85 / Base91。
四个动作：
  auto    把输入逐种当编码去解，能解出可打印文本的列出来（自动模式）
  encode  用 --scheme 指定的方案编码 --text
  decode  用 --scheme 指定的方案解码 --text
  steg    Base64 隐写：从每 4 字符组的「未使用位」里把隐藏的 bit 还原成字节（经典 CTF 题）

用法示例：
    python scripts/crypto/base_variants.py --action auto --text "flag"
    python scripts/crypto/base_variants.py --action encode --scheme base58 --text "flag{ok}"
    python scripts/crypto/base_variants.py --action decode --scheme base91 --text "<...>"
    python scripts/crypto/base_variants.py --action steg --text "QR==xx=="
"""
import argparse
import base64
import json
import sys

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B91 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\""


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + (out or "")


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        if ch not in B58:
            raise ValueError("非 Base58 字符: %r" % ch)
        n = n * 58 + B58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def b91encode(data: bytes) -> str:
    b, n, out = 0, 0, []
    for byte in data:
        b |= byte << n
        n += 8
        if n > 13:
            v = b & 8191
            if v > 88:
                b >>= 13
                n -= 13
            else:
                v = b & 16383
                b >>= 14
                n -= 14
            out.append(B91[v % 91] + B91[v // 91])
    if n:
        out.append(B91[b % 91])
        if n > 7 or b > 90:
            out.append(B91[b // 91])
    return "".join(out)


def b91decode(s: str) -> bytes:
    b = n = 0
    out = bytearray()
    v = -1
    for ch in s:
        if ch not in B91:
            continue
        c = B91.index(ch)
        if v < 0:
            v = c
        else:
            v += c * 91
            b |= v << n
            n += 13 if (v & 8191) > 88 else 14
            while n > 7:
                out.append(b & 255)
                b >>= 8
                n -= 8
            v = -1
    if v > -1:
        out.append((b | v << n) & 255)
    return bytes(out)


def _b64fix(s: str) -> str:
    s = s.strip().replace("\n", "").replace("\r", "").replace(" ", "")
    return s + "=" * ((4 - len(s) % 4) % 4)


SCHEMES = {
    "base64": (lambda b: base64.b64encode(b).decode(), lambda s: base64.b64decode(_b64fix(s))),
    "base64url": (lambda b: base64.urlsafe_b64encode(b).decode(), lambda s: base64.urlsafe_b64decode(_b64fix(s))),
    "base32": (lambda b: base64.b32encode(b).decode(), lambda s: base64.b32decode(_b64fix(s.upper()))),
    "base32hex": (lambda b: base64.b32hexencode(b).decode(), lambda s: base64.b32hexdecode(_b64fix(s.upper()))),
    "base58": (lambda b: b58encode(b), lambda s: b58decode(s)),
    "base85": (lambda b: base64.b85encode(b).decode(), lambda s: base64.b85decode(s)),
    "base91": (lambda b: b91encode(b), lambda s: b91decode(s)),
}


def printable_score(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for x in data if 32 <= x < 127 or x in (9, 10, 13))
    return ok / len(data)


def b64_steg_extract(s: str):
    """从 Base64 字符串每 4 字符组的未使用低位里抽隐藏位。
    组尾 '=='（原 1 字节）：第 2 个字符低 4 位藏着 4 bit；组尾 '='（原 2 字节）：第 3 个字符低 2 位藏着 2 bit。"""
    s = "".join(s.split())
    bits = []
    for i in range(0, len(s) - 3, 4):
        g = s[i:i + 4]
        if g[2:] == "==":
            v = B64_ALPHA.index(g[1]) & 0x0F
            bits.extend([(v >> k) & 1 for k in (3, 2, 1, 0)])
        elif g[3] == "=":
            v = B64_ALPHA.index(g[2]) & 0x03
            bits.extend([(v >> k) & 1 for k in (1, 0)])
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for b in bits[i:i + 8]:
            byte = (byte << 1) | b
        out.append(byte)
    return bytes(out), len(bits)


B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def main():
    ap = argparse.ArgumentParser(description="Base 家族变体（base64/url/32/32hex/58/85/91）+ Base64 隐写提取",
                                 epilog="示例: base_variants.py --action auto --text \"ZmxhZ3tvay99\"")
    ap.add_argument("--action", choices=["auto", "encode", "decode", "steg"], default="auto", help="auto/encode/decode/steg")
    ap.add_argument("--text", required=True, help="输入文本（编码前的明文 / 要解的密文）")
    ap.add_argument("--scheme", choices=list(SCHEMES), default="base64", help="encode/decode 用的方案")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if a.action == "steg":
        data, nbits = b64_steg_extract(a.text)
        txt = data.decode("utf-8", "replace")
        lines = ["[Base64 隐写提取] 抽到 %d bit → %d 字节" % (nbits, len(data)),
                 "[文本] %r" % txt, "[hex] %s" % data.hex()]
        payload = {"ok": True, "action": "steg", "bits": nbits, "bytes": len(data), "text": txt, "hex": data.hex()}
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
        return 0

    if a.action in ("encode", "decode"):
        enc, dec = SCHEMES[a.scheme]
        try:
            if a.action == "encode":
                out = enc(a.text.encode("utf-8"))
                payload = {"ok": True, "action": "encode", "scheme": a.scheme, "input": a.text, "output": out}
                lines = ["[编码] %s → %s" % (a.scheme, out)]
            else:
                raw = dec(a.text.strip())
                txt = raw.decode("utf-8", "replace")
                payload = {"ok": True, "action": "decode", "scheme": a.scheme, "input": a.text, "output": txt, "hex": raw.hex()}
                lines = ["[解码] %s → %r（%d 字节，hex=%s）" % (a.scheme, txt, len(raw), raw.hex()[:120])]
        except Exception as e:
            payload = {"ok": False, "error": "%s 失败: %s" % (a.scheme, e)}
            print(json.dumps(payload, ensure_ascii=False) if a.json else "[!] " + payload["error"])
            return 2
        print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
        return 0

    # auto：逐种当解码试
    tries = []
    for name in SCHEMES:
        try:
            raw = SCHEMES[name][1](a.text.strip())
            if raw:
                tries.append({"scheme": name, "output": raw.decode("utf-8", "replace"), "printable": round(printable_score(raw), 2), "bytes": len(raw)})
        except Exception:
            pass
    tries.sort(key=lambda x: -x["printable"])
    good = [t for t in tries if t["printable"] >= 0.85]
    lines = ["[输入] %s" % a.text, "[自动尝试] %d 种方案中 %d 种解出可打印文本：" % (len(SCHEMES), len(good))]
    for t in (good or tries[:5]):
        lines.append("  %-10s 可打印率 %.2f  %r" % (t["scheme"], t["printable"], t["output"][:80]))
    payload = {"ok": True, "action": "auto", "input": a.text, "results": tries, "good": good}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())