#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r8_crypto.py — 第 8 轮 Crypto 扩展 5 个脚本行为测试（base_variants / affine_playfair / rsa_extra / lcg_crack / md5_extend）。"""
import base64
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")


def run(script, *args, timeout=120):
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args, "--json")
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def test_crypto_base_variants_roundtrip_and_auto():
    for scheme in ("base58", "base91", "base32hex", "base64url"):
        j = run_json("crypto/base_variants.py", "--action", "encode", "--scheme", scheme, "--text", "flag{base_ok}")
        j2 = run_json("crypto/base_variants.py", "--action", "decode", "--scheme", scheme, "--text", j["output"])
        assert j2["output"] == "flag{base_ok}", (scheme, j2)
    b64 = base64.b64encode(b"hello-ctf").decode()
    j3 = run_json("crypto/base_variants.py", "--action", "auto", "--text", b64)
    assert any(g["scheme"] == "base64" and g["output"] == "hello-ctf" for g in j3["good"]), j3["good"]
    code, out, _ = run("crypto/base_variants.py", "--action", "decode", "--scheme", "base58", "--text", "0OIl", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_crypto_base64_steg_extraction():
    assert base64.b64decode("QU==") == b"A" and base64.b64decode("QUJ=") == b"AB"
    j = run_json("crypto/base_variants.py", "--action", "steg", "--text", "QU==QU==")
    assert j["bits"] == 8 and j["bytes"] == 1 and j["text"] == "D" and j["hex"] == "44", j


def test_crypto_affine_playfair_polybius():
    j = run_json("crypto/affine_playfair.py", "--cipher", "playfair", "--mode", "encrypt", "--key", "MONARCHY", "--text", "instruments")
    assert j["output"] == "GATLMZCLRQXA", j            # 教科书标准向量
    j2 = run_json("crypto/affine_playfair.py", "--cipher", "playfair", "--mode", "decrypt", "--key", "MONARCHY", "--text", "GATLMZCLRQXA")
    assert j2["output"].startswith("INSTRUMENTS"), j2
    e = run_json("crypto/affine_playfair.py", "--cipher", "affine", "--mode", "encrypt", "--a", "5", "--b", "8", "--text", "hello")
    d = run_json("crypto/affine_playfair.py", "--cipher", "affine", "--mode", "decrypt", "--a", "5", "--b", "8", "--text", e["output"])
    assert d["output"] == "hello", (e, d)
    b = run_json("crypto/affine_playfair.py", "--cipher", "affine", "--mode", "brute", "--text", "IHHWV")
    assert len(b["candidates"]) == 10 and all("a" in c and "score" in c for c in b["candidates"])
    code, out, _ = run("crypto/affine_playfair.py", "--cipher", "affine", "--mode", "decrypt", "--a", "2", "--b", "3", "--text", "abc", "--json")
    assert code == 2 and json.loads(out)["ok"] is False
    p = run_json("crypto/affine_playfair.py", "--cipher", "polybius", "--mode", "encrypt", "--text", "HELLO")
    assert p["output"] == "23 15 31 31 34", p
    p2 = run_json("crypto/affine_playfair.py", "--cipher", "polybius", "--mode", "decrypt", "--text", "23 15 31 31 34")
    assert p2["output"] == "HELLO", p2


def test_crypto_rsa_extra_broadcast_and_wiener():
    m, e = 42, 3
    ns = [1009 * 1013, 1019 * 1021, 1031 * 1033]
    cs = [pow(m, e, n) for n in ns]
    j = run_json("crypto/rsa_extra.py", "--attack", "broadcast", "--ns", ",".join(map(str, ns)), "--cs", ",".join(map(str, cs)), "--e", "3")
    assert j["exact"] is True and j["m"] == 42, j
    w = run_json("crypto/rsa_extra.py", "--attack", "wiener", "--n", "90581", "--e", "17993")
    assert w["d"] == 5 and w["p"] * w["q"] == 90581 and {w["p"], w["q"]} == {379, 239}, w
    code, out, _ = run("crypto/rsa_extra.py", "--attack", "broadcast", "--ns", "95,143", "--cs", "10,12", "--e", "3", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_crypto_lcg_crack_with_and_without_m():
    j = run_json("crypto/lcg_crack.py", "--seq", "1,12,27,8,30", "--m", "31", "--next", "3")
    assert j["solutions"][0] == {"m": 31, "a": 7, "c": 5} and j["next"] == [29, 22, 4], j
    j2 = run_json("crypto/lcg_crack.py", "--seq", "1,12,27,8,30")
    assert any(s["m"] == 31 and s["a"] == 7 and s["c"] == 5 for s in j2["solutions"]), j2["solutions"]
    code, out, _ = run("crypto/lcg_crack.py", "--seq", "1,2", "--json")
    assert code == 2


def test_crypto_md5_length_extension_matches_hashlib():
    secret, data, app = b"secret", b"user=guest", b"&role=admin"
    old = hashlib.md5(secret + data).hexdigest()
    j = run_json("crypto/md5_extend.py", "--hash", old, "--orig-len", str(len(secret) + len(data)), "--data", "user=guest", "--append", "&role=admin")
    glue = bytes.fromhex(j["glue_hex"])
    expect = hashlib.md5(secret + data + glue + app).hexdigest()
    assert j["new_hash"] == expect, (j, expect)
    assert bytes.fromhex(j["forged_hex"]) == data + glue + app
    code, out, _ = run("crypto/md5_extend.py", "--hash", "zz", "--orig-len", "5", "--append", "x", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_crypto_new_scripts_help():
    for s in ("crypto/base_variants.py", "crypto/affine_playfair.py", "crypto/rsa_extra.py", "crypto/lcg_crack.py", "crypto/md5_extend.py"):
        code, out, err = run(s, "--help")
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, out[:80], err[:200])


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e))
            print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())