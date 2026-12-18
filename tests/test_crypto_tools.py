#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_crypto_tools.py — Crypto 首批 5 个原创脚本的行为测试（只用标准库，subprocess 真跑脚本）。

运行：
    python tests/test_crypto_tools.py
    python tests/test_crypto_tools.py -v

覆盖：encoding_tool / classical_cipher / rsa_basic / xor_brute / hash_id 的正常路径、边界与 JSON 输出。
"""
import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CRYPTO = os.path.join(ROOT, "scripts", "crypto")
FLAG_RE_TEXT = "含 flag 特征"


def run(script, *args):
    p = subprocess.run(
        [sys.executable, os.path.join(CRYPTO, script)] + list(args),
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args):
    code, out, err = run(script, *args, "--json")
    assert code == 0, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


# ---------------------------------------------------------------- encoding_tool
def test_encoding_auto_finds_base64_flag():
    inp = base64.b64encode(b"flag{test}").decode()
    code, out, err = run("encoding_tool.py", "--input", inp)
    assert code == 0, out + err
    assert "flag{test}" in out and FLAG_RE_TEXT in out, out


def test_encoding_auto_json_first_is_flag_like():
    inp = base64.b64encode(b"flag{json_ok}").decode()
    j = run_json("encoding_tool.py", "--input", inp)
    assert j["ok"] and j["mode"] == "auto"
    assert j["candidates"][0]["flag_like"] is True
    assert j["candidates"][0]["output"] == "flag{json_ok}"


def test_encoding_roundtrips():
    cases = {
        "base64": "flag{round_trip}",
        "base32": "flag{round_trip}",
        "base58": "flag{round_trip}",
        "base85": "flag{round_trip}",
        "hex": "flag{round_trip}",
        "url": "flag{round trip&=?}",
        "morse": "HELLO WORLD 123",
    }
    for codec, text in cases.items():
        j = run_json("encoding_tool.py", "--input", text, "--mode", "encode", "--codec", codec)
        enc = j["output"]
        j2 = run_json("encoding_tool.py", "--input", enc, "--mode", "decode", "--codec", codec)
        assert j2["output"] == text, (codec, enc, j2)


def test_encoding_caesar_and_rot13():
    j = run_json("encoding_tool.py", "--input", "hello", "--mode", "encode", "--codec", "caesar", "--shift", "3")
    assert j["output"] == "khoor", j
    j2 = run_json("encoding_tool.py", "--input", "khoor", "--mode", "decode", "--codec", "caesar", "--shift", "3")
    assert j2["output"] == "hello", j2
    j3 = run_json("encoding_tool.py", "--input", "uryyb", "--mode", "decode", "--codec", "rot13")
    assert j3["output"] == "hello", j3


def test_encoding_bad_codec_input_returns_2():
    code, out, err = run("encoding_tool.py", "--input", "zz", "--mode", "decode", "--codec", "hex")
    assert code == 2, (code, out, err)
    code2, out2, err2 = run("encoding_tool.py", "--input", "abc", "--mode", "encode")
    assert code2 == 2 and "--codec" in (out2 + err2), (code2, out2, err2)


# ---------------------------------------------------------------- classical_cipher
def test_railfence_encode_decode_and_brute():
    j = run_json("classical_cipher.py", "--input", "WEAREDISCOVEREDFLEEATONCE", "--cipher", "railfence", "--action", "encode", "--rails", "3")
    assert j["output"] == "WECRLTEERDSOEEFEAOCAIVDEN", j
    j2 = run_json("classical_cipher.py", "--input", "WECRLTEERDSOEEFEAOCAIVDEN", "--cipher", "railfence", "--action", "decode", "--rails", "3")
    assert j2["output"] == "WEAREDISCOVEREDFLEEATONCE", j2
    j3 = run_json("classical_cipher.py", "--input", "WECRLTEERDSOEEFEAOCAIVDEN", "--cipher", "railfence")
    assert j3["action"] == "brute"
    assert j3["candidates"][0]["rails"] == 3 and j3["candidates"][0]["output"] == "WEAREDISCOVEREDFLEEATONCE", j3["candidates"][:2]


def test_vigenere_known_vector_and_guess():
    j = run_json("classical_cipher.py", "--input", "ATTACKATDAWN", "--cipher", "vigenere", "--key", "LEMON", "--action", "encode")
    assert j["output"] == "LXFOPVEFRNHR", j
    j2 = run_json("classical_cipher.py", "--input", "LXFOPVEFRNHR", "--cipher", "vigenere", "--key", "LEMON")
    assert j2["decrypt_plus"] == "ATTACKATDAWN", j2
    plain = "INTHENINETEENTHSEVENTYSEVENYEARSOFOURCTFCOMPETITIONWEBEGANOURTRAININGWITHCLASSICALCIPHERSANDMORES"
    enc = run_json("classical_cipher.py", "--input", plain, "--cipher", "vigenere", "--key", "LEMON", "--action", "encode")["output"]
    j3 = run_json("classical_cipher.py", "--input", enc, "--cipher", "vigenere")
    assert j3["action"] == "keylen_guess"
    assert j3["guess"][0]["length"] == 5, j3["guess"][:3]


def test_bacon_decode():
    # A=00000 B=00001 C=00010
    j = run_json("classical_cipher.py", "--input", "00000 00001 00010", "--cipher", "bacon")
    outs = [c["output"] for c in j["candidates"]]
    assert any(o.startswith("ABC") for o in outs), outs
    # A/B 字母形式
    j2 = run_json("classical_cipher.py", "--input", "aaaaa aaaab aaaba", "--cipher", "bacon")
    assert any(c["output"].startswith("ABC") for c in j2["candidates"]), j2


def test_freq_caesar_top5_contains_hello_world():
    j = run_json("classical_cipher.py", "--input", "KHOOR ZRUOG", "--cipher", "freq")
    hits = [c for c in j["caesar_top"] if c["shift"] == 3 and c["output"] == "HELLO WORLD"]
    assert hits, j["caesar_top"]
    assert 0.0 < j["ic"] <= 1.0


# ---------------------------------------------------------------- rsa_basic
def test_rsa_decrypt_with_pq():
    j = run_json("rsa_basic.py", "--n", "3233", "--e", "17", "--c", "2790", "--p", "61", "--q", "53")
    assert j["m"] == "65" and j["text"] == "A", j
    code, out, _ = run("rsa_basic.py", "--n", "3233", "--e", "17", "--c", "2790", "--p", "61", "--q", "53")
    assert code == 0 and "文本: A" in out


def test_rsa_fermat_factor_and_auto_decrypt():
    p, q = 1000000007, 1000000009
    n = p * q
    m = int.from_bytes(b"hi", "big")
    c = pow(m, 65537, n)
    j = run_json("rsa_basic.py", "--n", str(n), "--e", "65537", "--c", str(c))
    assert {j["p"], j["q"]} == {str(p), str(q)}, j
    assert j["text"] == "hi", j


def test_rsa_small_e_attack():
    m = int.from_bytes(b"ok", "big")
    e = 3
    n = 10 ** 200 + 7  # 足够大且与 c 无关：c = m^3 远小于 n
    c = m ** e
    j = run_json("rsa_basic.py", "--n", str(n), "--e", "3", "--c", str(c), "--action", "small_e")
    assert j["m"] == str(m) and j["text"] == "ok" and j["k"] == 0, j


def test_rsa_common_modulus_attack():
    p, q = 1000000007, 1000000009
    n = p * q
    e1, e2 = 17, 65537
    m = int.from_bytes(b"cm", "big")
    c1, c2 = pow(m, e1, n), pow(m, e2, n)
    j = run_json("rsa_basic.py", "--n", str(n), "--e", str(e1), "--c", str(c1), "--e2", str(e2), "--c2", str(c2), "--action", "common_modulus")
    assert j["m"] == str(m) and j["text"] == "cm", j


def test_rsa_cannot_factor_prime_n():
    n = 1000000007  # 素数
    code, out, err = run("rsa_basic.py", "--n", str(n), "--e", "65537", "--c", "123")
    assert code == 1 and "没能分解" in out, (code, out[-200:], err[-200:])


# ---------------------------------------------------------------- xor_brute
def test_xor_single_byte_brute():
    plain = b"flag{xor_ok}"
    data = xor(plain, b"\x42")
    j = run_json("xor_brute.py", "--data", data.hex(), "--encoding", "hex", "--mode", "single", "--top", "3")
    top = j["candidates"][0]
    assert top["key_hex"] == "42" and top["flag_like"] is True and "flag{xor_ok}" in top["text"], j["candidates"]


def test_xor_repeating_explicit_key():
    plain = b"flag{repeating_xor_works_fine}"
    data = xor(plain, b"KEY")
    j = run_json("xor_brute.py", "--data", data.hex(), "--mode", "repeating", "--key", "KEY")
    assert j["flag_like"] is True and "flag{repeating_xor_works_fine}" in j["text"], j


def test_xor_repeating_auto_recovers_flag():
    plain = b"flag{repeating_auto_key_recover} "
    data = xor(plain, b"KEY")
    j = run_json("xor_brute.py", "--data", data.hex(), "--mode", "repeating", "--top", "3")
    texts = [c["text"] for c in j["candidates"]]
    assert any("flag{repeating_auto_key_recover}" in t for t in texts), texts
    assert j["candidates"][0]["key_hex"] == b"KEY".hex() or any(c["key_hex"] == b"KEY".hex() for c in j["candidates"]), j["candidates"]


def test_xor_known_plaintext_crib():
    plain = b"flag{known_plain_crib}"
    data = xor(plain, b"ABCD")
    j = run_json("xor_brute.py", "--data", data.hex(), "--mode", "known", "--key", "flag{")
    assert j["period"] == 4 and "flag{known_plain_crib}" in j["text"] and j["flag_like"] is True, j


def test_xor_base64_input_accepted():
    data = xor(b"flag{b64_input}", b"\x11")
    j = run_json("xor_brute.py", "--data", base64.b64encode(data).decode(), "--encoding", "base64", "--mode", "single")
    assert j["candidates"][0]["key_hex"] == "11" and "flag{b64_input}" in j["candidates"][0]["text"], j["candidates"][:1]


# ---------------------------------------------------------------- hash_id
def test_hash_identify_families():
    md5pass = hashlib.md5(b"password").hexdigest()
    j = run_json("hash_id.py", "--hash", md5pass)
    names = [c["name"] for c in j["candidates"]]
    assert "MD5" in names and "NTLM" in names and "MD4" in names, names
    for algo, name in (("sha1", "SHA1"), ("sha256", "SHA256"), ("sha384", "SHA384"), ("sha512", "SHA512")):
        h = hashlib.new(algo, b"x").hexdigest()
        jj = run_json("hash_id.py", "--hash", h)
        assert any(c["name"] == name for c in jj["candidates"]), (algo, jj["candidates"])
    jb = run_json("hash_id.py", "--hash", "$2b$12$" + "a" * 53)
    assert jb["candidates"][0]["name"].startswith("bcrypt") and jb["candidates"][0]["verifiable"] is False, jb
    mysql = "*" + hashlib.sha1(hashlib.sha1(b"password").digest()).hexdigest().upper()
    jm = run_json("hash_id.py", "--hash", mysql)
    assert any(c["algo"] == "mysql5" for c in jm["candidates"]), jm["candidates"]


def test_hash_base64_form_is_translated_to_hex():
    digest = hashlib.md5(b"password").digest()
    j = run_json("hash_id.py", "--hash", base64.b64encode(digest).decode())
    assert any("Base64 形态" in c["name"] for c in j["candidates"]), j["candidates"]
    assert any(n.startswith("输入是 Base64") for n in j["notes"]), j["notes"]


def test_hash_wordlist_verify_md5_ntlm_sha256():
    md5pass = hashlib.md5(b"password").hexdigest()
    j = run_json("hash_id.py", "--hash", md5pass, "--wordlist", "admin,password,123456")
    assert j["cracked"] and j["cracked"][0]["algo"] == "md5" and j["cracked"][0]["word"] == "password", j["cracked"]
    ntlm = "8846F7EAEE8FB117AD06BDD830B7586C"
    j2 = run_json("hash_id.py", "--hash", ntlm, "--wordlist", "password")
    assert any(c["algo"] == "ntlm" and c["word"] == "password" for c in j2["cracked"]), j2["cracked"]
    flagpw = "flag{hash_ok}"
    j3 = run_json("hash_id.py", "--hash", hashlib.sha256(flagpw.encode()).hexdigest(), "--wordlist", "a,flag{hash_ok},b")
    assert j3["cracked"] and j3["cracked"][0]["algo"] == "sha256" and j3["cracked"][0]["word"] == flagpw, j3["cracked"]
    code, out, _ = run("hash_id.py", "--hash", md5pass, "--wordlist", "wrong,words")
    assert code == 0 and "✘" in out, out


def test_md4_standard_vectors():
    spec = importlib.util.spec_from_file_location("hash_id_mod", os.path.join(CRYPTO, "hash_id.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert mod.md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    assert mod.md4(b"message digest").hex() == "d9130a8164549fe818874806e1c7014b"


def test_all_crypto_scripts_help_and_json_flag():
    for s in ("encoding_tool.py", "classical_cipher.py", "rsa_basic.py", "xor_brute.py", "hash_id.py"):
        code, out, err = run(s, "--help")
        assert code == 0 and "usage" in out.lower(), (s, code, out[:80], err[:200])
        assert "--json" in out, (s, "help 里没有 --json")


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    verbose = "-v" in sys.argv or "--verbose" in sys.argv
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e))
            print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
            if verbose:
                import traceback
                traceback.print_exc()
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())