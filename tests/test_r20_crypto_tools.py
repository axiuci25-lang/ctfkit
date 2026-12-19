#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r20_crypto_tools.py — 第 20 轮 crypto 扩到 16（4 子类×4）：rsa_wiener / rsa_hastad / cbc_flip / tea_tool / hash_crack / mt19937_predict 行为测试。"""
import hashlib
import json
import math
import os
import random
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r20-crypto-")


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def test_rsa_wiener():
    p, q = (1 << 61) - 1, (1 << 89) - 1
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 65537
    assert math.gcd(d, phi) == 1
    e = pow(d, -1, phi)
    m = int.from_bytes(b"flag{wiener}", "big")
    assert m < n
    c = pow(m, e, n)
    j = run_json("crypto/rsa_wiener.py", "--n", str(n), "--e", str(e), "--c", str(c))
    assert j["ok"] and j["found"] is True, j
    assert int(j["d"]) == d and {int(j["p"]), int(j["q"])} == {p, q}, j
    assert int(j["m"]) == m and j["plaintext"] == "flag{wiener}" and j["flags"] == ["flag{wiener}"], j
    # 非 Wiener 情形：d 很大（e 很小）→ found False
    j2 = run_json("crypto/rsa_wiener.py", "--n", str(1000003 * 1000033), "--e", "65537")
    assert j2["ok"] and j2["found"] is False and "hints" in j2, j2
    assert run("crypto/rsa_wiener.py", "--n", "abc", "--e", "3")[0] == 2


def test_rsa_hastad():
    # m^3（9 字节 = 72 bit → 216 bit）必须小于三个模数之积：取 61/89/107 位梅森素数（乘积 257 bit）
    m = int.from_bytes(b"flag{has}", "big")
    e = 3
    primes = [(1 << 61) - 1, (1 << 89) - 1, (1 << 107) - 1]
    assert m ** e < primes[0] * primes[1] * primes[2]
    triples = ";".join("%d,%d" % (ni, pow(m, e, ni)) for ni in primes)
    j = run_json("crypto/rsa_hastad.py", "--e", "3", "--triples", triples)
    assert j["ok"] and j["exact_root"] is True and j["groups"] == 3, j
    assert int(j["m"]) == m and j["plaintext"] == "flag{has}" and j["flags"] == ["flag{has}"], j
    # 只有 2 组（< e）要报错
    code, out, _ = run("crypto/rsa_hastad.py", "--e", "3", "--triples", ";".join("%d,%d" % (ni, pow(m, e, ni)) for ni in primes[:2]))
    assert code == 2 and "至少 e=3" in json.loads(out)["error"], out
    # 组数够但明文^e >= N（用很小的模数、500^3=1.25e8 > 101*103*107）：CRT 值不是完全三次方
    small = [101, 103, 107]
    assert 500 ** 3 > 101 * 103 * 107
    triples2 = ";".join("%d,%d" % (ni, pow(500, 3, ni)) for ni in small)
    j2 = run_json("crypto/rsa_hastad.py", "--e", "3", "--triples", triples2)
    assert j2["ok"] and j2["exact_root"] is False and "crt_value" in j2, j2


def test_cbc_flip():
    ct = bytes(range(32))
    j = run_json("crypto/cbc_flip.py", "--cipher", ct.hex(), "--block-index", "1", "--offset", "4", "--known", "a", "--want", "b")
    assert j["ok"] and j["target"] == "ciphertext" and j["delta"] == "0x03" and j["modified_block"] == 0 and j["garbled_block"] == 0, j
    assert j["byte_offset_in_ciphertext"] == 4, j
    mod = bytes.fromhex(j["modified_ciphertext"])
    assert mod[4] == ct[4] ^ 0x03 and all(mod[i] == ct[i] for i in range(32) if i != 4), mod.hex()
    # 用 0x 形式，目标第 2 块 → 改 C1
    j2 = run_json("crypto/cbc_flip.py", "--cipher", ct.hex(), "--block-index", "2", "--offset", "0", "--known", "0x30", "--want", "0x31")
    assert j2["modified_block"] == 1 and j2["byte_offset_in_ciphertext"] == 16 and j2["garbled_block"] == 1, j2
    mod2 = bytes.fromhex(j2["modified_ciphertext"])
    assert mod2[16] == ct[16] ^ 0x01 and mod2[0] == ct[0], mod2.hex()
    # 目标第 0 块 → 改 IV
    j3 = run_json("crypto/cbc_flip.py", "--cipher", ct.hex(), "--block-index", "0", "--offset", "15", "--known", "x", "--want", "y")
    assert j3["target"] == "iv" and j3["iv_offset"] == 15 and j3["delta"] == "0x01", j3
    # 非法输入
    assert run("crypto/cbc_flip.py", "--cipher", "zz", "--block-index", "1", "--offset", "0", "--known", "a", "--want", "b")[0] == 2
    assert run("crypto/cbc_flip.py", "--cipher", ct.hex()[:30], "--block-index", "1", "--offset", "0", "--known", "a", "--want", "b")[0] == 2


def test_tea_tool():
    key0 = "00" * 16
    # 标准 TEA 测试向量：全零密钥 + 全零块 → 0x41ea3a0a 0x94baa940（u32 LE 写字节）
    j = run_json("crypto/tea_tool.py", "--algo", "tea", "--mode", "encrypt", "--key", key0, "--data", "00" * 8)
    assert j["ok"] and j["result_hex"] == bytes.fromhex("0a3aea4140a9ba94").hex(), j
    jd = run_json("crypto/tea_tool.py", "--algo", "tea", "--mode", "decrypt", "--key", key0, "--data", j["result_hex"])
    assert jd["result_hex"] == "00" * 8, jd
    # 标准 XTEA 测试向量：全零密钥 + 全零块 → 0xdee9d4d8 0xf7131ed9
    jx = run_json("crypto/tea_tool.py", "--algo", "xtea", "--mode", "encrypt", "--key", key0, "--data", "00" * 8)
    assert jx["ok"] and jx["result_hex"] == bytes.fromhex("d8d4e9de d91e13f7".replace(" ", "")).hex(), jx
    # 带密钥回环 + 文本解出
    key = "000102030405060708090a0b0c0d0e0f"
    pt = "flag{tea_ok}".encode().hex()
    # 8 字节分块：12 字节不是 8 的倍数 → 用 16 字节明文
    pt16 = "flag{tea_is_ok!}"[::-1][::-1].encode().hex()  # 16 字节
    assert len(bytes.fromhex(pt16)) == 16
    enc = run_json("crypto/tea_tool.py", "--algo", "xtea", "--mode", "encrypt", "--key", key, "--data", pt16)
    dec = run_json("crypto/tea_tool.py", "--algo", "xtea", "--mode", "decrypt", "--key", key, "--data", enc["result_hex"])
    assert dec["result_hex"] == pt16 and dec["result_text"] == bytes.fromhex(pt16).decode(), dec
    assert run("crypto/tea_tool.py", "--algo", "tea", "--mode", "encrypt", "--key", "00", "--data", "00" * 8)[0] == 2
    assert run("crypto/tea_tool.py", "--algo", "tea", "--mode", "encrypt", "--key", key, "--data", "000102")[0] == 2


def test_hash_crack():
    h = hashlib.md5(b"password").hexdigest()
    j = run_json("crypto/hash_crack.py", "--hash", h, "--wordlist", "123456,password,admin")
    assert j["ok"] and j["algo"] == "md5" and j["found"] is True and j["plaintext"] == "password" and j["tried"] == 2, j
    jm = run_json("crypto/hash_crack.py", "--hash", h.upper(), "--wordlist", "nope,other")
    assert jm["found"] is False and jm["plaintext"] is None and jm["tried"] == 2, jm
    hs = hashlib.sha256(b"secret").hexdigest()
    p = os.path.join(TMP, "wl.txt")
    with open(p, "w") as f:
        f.write("foo\nsecret\nbar\n")
    jf = run_json("crypto/hash_crack.py", "--hash", hs, "--file", p)
    assert jf["algo"] == "sha256" and jf["plaintext"] == "secret" and jf["total"] == 3, jf
    # 长度不合法 / 算法与长度不符
    assert run("crypto/hash_crack.py", "--hash", "xyz", "--wordlist", "a")[0] == 2
    assert run("crypto/hash_crack.py", "--hash", h, "--algo", "sha256", "--wordlist", "a")[0] == 2
    assert run("crypto/hash_crack.py", "--hash", h, "--no-builtin")[0] == 2  # v1.9.1：缺词报错需显式禁用内置字典


def test_mt19937_predict():
    r = random.Random(12345)
    outs = [r.getrandbits(32) for _ in range(624)]
    expect = [r.getrandbits(32) for _ in range(5)]
    j = run_json("crypto/mt19937_predict.py", "--outputs", ",".join(str(x) for x in outs), "--count", "5")
    assert j["ok"] and j["mode"] == "state" and j["predicted"] == expect, (j["predicted"], expect)
    # 输出不足 624 且没给时间窗 → 报错 2
    code, out, _ = run("crypto/mt19937_predict.py", "--outputs", "1,2,3")
    assert code == 2 and "624" in json.loads(out)["error"], out
    # 时间种子爆破
    ts = 1700000123
    rr = random.Random(ts)
    first, second = rr.getrandbits(32), rr.getrandbits(32)
    exp2 = [rr.getrandbits(32) for _ in range(3)]
    j2 = run_json("crypto/mt19937_predict.py", "--outputs", "%d,%d" % (first, second), "--time-seed", "1700000100-1700000150", "--count", "3")
    assert j2["seed_found"] is True and j2["seed"] == ts and j2["predicted"] == exp2, j2
    j3 = run_json("crypto/mt19937_predict.py", "--outputs", "%d" % first, "--time-seed", "1700000000-1700000005")
    assert j3["seed_found"] is False and j3["predicted"] == [], j3


def test_r20_crypto_help():
    for s in ("rsa_wiener", "rsa_hastad", "cbc_flip", "tea_tool", "hash_crack", "mt19937_predict"):
        code, out, err = run("crypto/%s.py" % s, "--help", with_json=False)
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, err[:200])


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn(); passed += 1; print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e)); print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())