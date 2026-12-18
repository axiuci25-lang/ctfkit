#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""keystream_reuse.py — 流密码/OTP 密钥流重用恢复（CTFkit · crypto 原创）

给定两条复用同一密钥流（或同一 OTP）的密文 c1/c2（hex），计算 c1 XOR c2；
若提供 --known（c1 的已知明文）或 --known-hex，则反推出密钥流并恢复 c2 的明文。
"""
import argparse
import json
import sys


def parse_hex(s, name):
    t = "".join(str(s).split()).replace("0x", "").replace("0X", "")
    if not t:
        raise ValueError("%s 为空" % name)
    if len(t) % 2:
        raise ValueError("%s 的 hex 长度必须为偶数" % name)
    try:
        return bytes.fromhex(t)
    except ValueError:
        raise ValueError("%s 不是合法 hex" % name)


def xor_bytes(a, b):
    n = min(len(a), len(b))
    return bytes(x ^ y for x, y in zip(a[:n], b[:n]))


def disp(b):
    return {"len": len(b), "hex": b[:128].hex(),
            "ascii": "".join(chr(x) if 32 <= x < 127 else "." for x in b[:128]),
            "text": b.decode("utf-8", "replace")[:200]}


def main():
    ap = argparse.ArgumentParser(description="流密码/OTP 密钥流重用恢复")
    ap.add_argument("--c1", required=True, help="第一条密文 hex")
    ap.add_argument("--c2", required=True, help="第二条密文 hex")
    ap.add_argument("--known", help="c1 的已知明文（文本，UTF-8）")
    ap.add_argument("--known-hex", help="c1 的已知明文（hex）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        if a.known is not None and a.known_hex is not None:
            raise ValueError("--known 与 --known-hex 二选一")
        c1 = parse_hex(a.c1, "c1")
        c2 = parse_hex(a.c2, "c2")
        known = None
        if a.known is not None:
            known = a.known.encode("utf-8")
        elif a.known_hex is not None:
            known = parse_hex(a.known_hex, "known-hex")
        if known is not None and len(known) > len(c1):
            raise ValueError("已知明文长度 %d 超过 c1 长度 %d" % (len(known), len(c1)))
    except ValueError as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2

    x = xor_bytes(c1, c2)
    x_ascii = "".join(chr(b) if 32 <= b < 127 else "." for b in x)
    r = {"ok": True, "c1_len": len(c1), "c2_len": len(c2), "xor_len": len(x),
         "xor_hex": x.hex(), "xor_ascii": x_ascii,
         "printable_ratio": round(sum(1 for b in x if 32 <= b < 127) / len(x), 3) if x else 0.0}
    if known is not None:
        ks = xor_bytes(c1, known)
        rec = xor_bytes(c2, ks)
        # also recover c1 plaintext from c2? only if c2 known; skip
        r.update({"known_len": len(known), "keystream_hex": ks.hex(),
                  "recovered_plain2": disp(rec),
                  "recovered_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in rec)})
        r["verdict"] = "recovered"
    else:
        r["verdict"] = "xor_only"
        r["hint"] = "提供 --known 或 --known-hex（c1 的已知明文）即可恢复 c2 明文"
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[keystream_reuse] xor(%d bytes) ascii=%s" % (len(x), x_ascii[:120]))
        if known is not None:
            print("  keystream=%s" % r["keystream_hex"][:120])
            print("  plain2(text)=%r" % r["recovered_plain2"]["text"][:120])
            print("  plain2(ascii)=%s" % r["recovered_ascii"][:120])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)