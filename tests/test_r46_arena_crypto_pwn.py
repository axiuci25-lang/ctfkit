#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r46_arena_crypto_pwn.py — 第 46 轮（v1.13.0）：Crypto 5 + Pwn 5（纯 Python 模拟判题）端到端。

覆盖：
  * scripts/academy/academy.json：6 方向全部 ready、各 6 步，arena 20 条（4 方向各 5），工具 id 与题 id 全部有效；
  * /challenges：54 关（原 44 + Crypto 5 + Pwn 5），新题分类 Crypto/Pwn，不泄露 flag；
  * /challenge/<id> 与 /lab/file/<id>/<name>：10 关页面可访问、附件下载正常、附件文本不出现明文 flag；
  * 端到端可解性：测试脚本只用下载到的附件推导 flag（不读 _lab_guides/_arena 内部答案），逐关提交，
    10 关全部 accepted 且归属正确，进度 10/54；/api/next 剩余 44；/guide/<id> 全部 200 并含答案。
"""
import ast
import base64
import importlib.util
import io
import json
import math
import os
import re
import socket
import string
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "scripts", "web", "lab", "vuln_lab.py")
ACADEMY = os.path.join(ROOT, "scripts", "academy", "academy.json")
MANIFEST = os.path.join(ROOT, "scripts", "manifest.json")
TMP = tempfile.mkdtemp(prefix="ctfkit-r46-")
NEW_IDS = ["crypto_caesar_tea", "crypto_xor_twin", "crypto_rsa_small_e", "crypto_hash_weakpass", "crypto_rsa_shared_prime",
           "pwn_ret2win_mock", "pwn_canary_guard", "pwn_fmt_whisper", "pwn_rop_paper", "pwn_ret2libc_leak"]


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


PORT = free_port()
BASE = "http://127.0.0.1:%d" % PORT
PY = sys.executable
proc = subprocess.Popen([PY, LAB, "--port", str(PORT),
                         "--progress-file", os.path.join(TMP, "progress.json"),
                         "--mistakes-file", os.path.join(TMP, "mistakes.json")],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
_t0 = time.time()
while time.time() - _t0 < 15:
    try:
        urllib.request.urlopen(BASE + "/", timeout=1).read()
        break
    except Exception:
        time.sleep(0.2)
else:
    proc.kill()
    raise RuntimeError("vuln_lab 启动超时")


def fetch_raw(path):
    try:
        with urllib.request.urlopen(BASE + path, timeout=5) as r:
            return r.status, dict(r.headers.items()), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read()


def fetch(path):
    st, hd, raw = fetch_raw(path)
    return st, hd, raw.decode("utf-8", "replace")


def download(cid, name):
    st, hd, raw = fetch_raw("/lab/file/%s/%s" % (cid, name))
    assert st == 200, (cid, name, st)
    sub = os.path.join(TMP, cid)
    os.makedirs(sub, exist_ok=True)
    path = os.path.join(sub, name)
    with open(path, "wb") as f:
        f.write(raw)
    return path, raw


def post_json(path, obj):
    req = urllib.request.Request(BASE + path, data=json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                                 headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, json.loads(r.read().decode("utf-8", "replace"))


def run_script(script_path, *args, timeout=15):
    p = subprocess.run([PY, script_path] + list(args), capture_output=True, text=True, timeout=timeout, cwd=os.path.dirname(script_path))
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def extract_flag(text):
    m = re.search(r"flag\{[a-z0-9_]+\}", text)
    return m.group(0) if m else None


# ── 学院数据源：6 方向全部 ready、20 关索引 ─────────────────────────────────
def test_academy_all_ready_and_links():
    data = json.load(open(ACADEMY, encoding="utf-8"))
    dirs = data["directions"]
    assert [d["id"] for d in dirs] == ["overview", "web", "reverse", "misc", "crypto", "pwn"], [d["id"] for d in dirs]
    manifest = json.load(open(MANIFEST, encoding="utf-8"))
    tool_ids = {t["id"] for t in manifest["tools"]}
    arena_ids = {a["id"] for a in data["arena"]}
    assert len(data["arena"]) == 20 and set(NEW_IDS) <= arena_ids
    for direction in ("reverse", "misc", "crypto", "pwn"):
        assert sum(1 for a in data["arena"] if a["direction"] == direction) == 5, direction
    for d in dirs:
        assert d["status"] == "ready", d["id"]
        assert len(d["steps"]) == 6, (d["id"], len(d["steps"]))
        for i, st in enumerate(d["steps"], 1):
            assert st["n"] == i and st["title"] and st["body"] and st["pitfall"], (d["id"], i)
            assert st["tools"] and all(tid in tool_ids for tid in st["tools"]), (d["id"], i, st["tools"])
            assert all(cid in arena_ids or cid in {"robots", "base64", "sqli_union", "sqli_err", "sqli_post", "sqli_json", "sqli_bool", "sqli_time"} for cid in st["challenges"]), (d["id"], i, st["challenges"])
    referenced = set()
    for d in dirs:
        for st in d["steps"]:
            referenced |= set(st["challenges"])
    assert set(NEW_IDS) <= referenced, sorted(set(NEW_IDS) - referenced)


def test_lab_metadata_54_and_new_categories():
    st, hd, body = fetch("/challenges")
    assert st == 200 and "application/json" in hd.get("Content-Type", "")
    j = json.loads(body)
    assert j["count"] == 54 and len(j["challenges"]) == 54, j["count"]
    by_id = {c["id"]: c for c in j["challenges"]}
    for cid in NEW_IDS:
        assert cid in by_id, cid
        c = by_id[cid]
        assert c["path"] == "/challenge/%s" % cid
        assert c["category"] in ("Crypto", "Pwn")
        assert len(c["story"]) >= 12 and len(c["hint"]) >= 8 and c["guide"] == "/guide/%s" % cid
    assert "flag{" not in body
    home = fetch("/")[2]
    assert "共 <b>54</b> 个关卡" in home and "Crypto" in home and "Pwn" in home
    assert "flag{" not in home


def test_pages_attachments_and_no_literal_flags():
    for cid in NEW_IDS:
        st, _, body = fetch("/challenge/%s" % cid)
        assert st == 200 and ("新篇" in body) and ("/lab/file/%s/" % cid) in body and ("/guide/%s" % cid) in body, cid
        assert not re.search(r"flag\{[a-z0-9_]+\}", body), ("页面不应直接泄露 flag", cid)
    expected = {
        "crypto_caesar_tea": [("cipher.txt", b"mshn{")],
        "crypto_xor_twin": [("known.txt", b"GET /index.html"), ("twin.txt", b"C1_HEX")],
        "crypto_rsa_small_e": [("rsa.txt", b"e = 3")],
        "crypto_hash_weakpass": [("hash.txt", b"f25a2fc7")],
        "crypto_rsa_shared_prime": [("rsa_shared.txt", b"n1 =")],
        "pwn_ret2win_mock": [("ret2win.py", b"WIN = 0x401234")],
        "pwn_canary_guard": [("canary.py", b"PREFIX_HASHES")],
        "pwn_fmt_whisper": [("fmt.py", b"STACK =")],
        "pwn_rop_paper": [("rop.py", b"GADGETS =")],
        "pwn_ret2libc_leak": [("ret2libc.py", b"PUTS_LEAK = 0x7f3b2c084420")],
    }
    for cid, checks in expected.items():
        for name, needle in checks:
            path, raw = download(cid, name)
            assert needle in raw, (cid, name)
            assert not re.search(rb"flag\{[a-z0-9_]+\}", raw), ("附件不应含明文 flag", cid, name)
    st, _, _ = fetch_raw("/lab/file/crypto_caesar_tea/nope.txt")
    assert st == 404
    st, _, _ = fetch("/challenge/no_such_arena_level")
    assert st == 404


# ── 端到端：只用附件推出 flag 再提交 ────────────────────────────────────────
def _icbrt(n):
    lo, hi = 0, 1
    while hi ** 3 < n:
        hi *= 2
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** 3 < n:
            lo = mid + 1
        else:
            hi = mid
    return lo


def _solve(cid):
    if cid == "crypto_caesar_tea":
        path, _ = download(cid, "cipher.txt")
        cipher = open(path, encoding="utf-8").read().strip()
        for k in range(26):
            dec = "".join(chr((ord(ch) - 97 - k) % 26 + 97) if "a" <= ch <= "z" else ch for ch in cipher)
            f = extract_flag(dec)
            if f:
                return f
        raise AssertionError("caesar no flag")
    if cid == "crypto_xor_twin":
        kp, _ = download(cid, "known.txt")
        tp, _ = download(cid, "twin.txt")
        known = open(kp, "rb").read()
        vals = {}
        for line in open(tp, encoding="utf-8"):
            if "=" in line:
                k, v = [x.strip() for x in line.split("=", 1)]
                vals[k] = v
        c1, c2 = bytes.fromhex(vals["C1_HEX"]), bytes.fromhex(vals["C2_HEX"])
        key = bytes(a ^ b for a, b in zip(c1, known))[:int(vals["KEY_LEN"])]
        plain = bytes(x ^ key[i % len(key)] for i, x in enumerate(c2)).decode()
        return extract_flag(plain)
    if cid == "crypto_rsa_small_e":
        path, _ = download(cid, "rsa.txt")
        txt = open(path, encoding="utf-8").read()
        vals = {k: int(v) for k, v in re.findall(r"(\w+)\s*=\s*(\d+)", txt)}
        m = _icbrt(vals["c"])
        assert pow(m, vals["e"], vals["n"]) == vals["c"]
        return extract_flag(m.to_bytes((m.bit_length() + 7) // 8, "big").decode())
    if cid == "crypto_hash_weakpass":
        path, _ = download(cid, "hash.txt")
        digest = open(path, encoding="utf-8").read().split()[0]
        p = subprocess.run([PY, os.path.join(ROOT, "scripts", "crypto", "hash_crack.py"), "--hash", digest, "--json"],
                           capture_output=True, text=True, timeout=20)
        assert p.returncode == 0, p.stderr
        j = json.loads(p.stdout)
        assert j["ok"] and j["found"] and j["plaintext"]
        return "flag{%s}" % j["plaintext"]
    if cid == "crypto_rsa_shared_prime":
        path, _ = download(cid, "rsa_shared.txt")
        txt = open(path, encoding="utf-8").read()
        vals = {k: int(v) for k, v in re.findall(r"(\w+)\s*=\s*(\d+)", txt)}
        p = math.gcd(vals["n1"], vals["n2"])
        q = vals["n1"] // p
        d = pow(vals["e"], -1, (p - 1) * (q - 1))
        m = pow(vals["c"], d, vals["n1"])
        return extract_flag(m.to_bytes((m.bit_length() + 7) // 8, "big").decode())
    if cid == "pwn_ret2win_mock":
        path, _ = download(cid, "ret2win.py")
        src = open(path, encoding="utf-8").read()
        buf = int(re.search(r"BUF\s*=\s*(\d+)", src).group(1))
        rbp = int(re.search(r"SAVED_RBP\s*=\s*(\d+)", src).group(1))
        win = re.search(r"WIN\s*=\s*(0x[0-9a-fA-F]+|\d+)", src).group(1)
        rc, out, err = run_script(path, "--offset", str(buf + rbp), "--win", win)
        assert rc == 0, out + err
        return extract_flag(out)
    if cid == "pwn_canary_guard":
        path, _ = download(cid, "canary.py")
        spec = importlib.util.spec_from_file_location("r46_canary", path)
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        alphabet = string.ascii_letters + string.digits
        prefix = ""
        for _ in range(mod.CANARY_LEN):
            for ch in alphabet:
                if mod.oracle(prefix + ch):
                    prefix += ch
                    break
            else:
                raise AssertionError("canary prefix brute failed")
        rc, out, err = run_script(path, prefix)
        assert rc == 0, out + err
        return extract_flag(out)
    if cid == "pwn_fmt_whisper":
        path, _ = download(cid, "fmt.py")
        for idx in range(1, 13):
            rc, out, err = run_script(path, "--index", str(idx))
            assert rc == 0, out + err
            f = extract_flag(out)
            if f:
                assert idx == 7, idx
                return f
        raise AssertionError("fmt no flag")
    if cid == "pwn_rop_paper":
        path, _ = download(cid, "rop.py")
        src = open(path, encoding="utf-8").read()
        m = re.search(r"GADGETS\s*=\s*(\{.*?\})", src, re.S)
        gadgets = ast.literal_eval(m.group(1))
        chain = ",".join(hex(gadgets[k]) for k in ("pop_rdi", "binsh", "system"))
        rc, out, err = run_script(path, "--chain", chain)
        assert rc == 0, out + err
        return extract_flag(out)
    if cid == "pwn_ret2libc_leak":
        path, _ = download(cid, "ret2libc.py")
        src = open(path, encoding="utf-8").read()
        def const(name):
            return int(re.search(name + r"\s*=\s*(0x[0-9a-fA-F]+|\d+)", src).group(1), 0)
        base = const("PUTS_LEAK") - const("PUTS_OFF")
        system = base + const("SYSTEM_OFF")
        binsh = base + const("BINSH_OFF")
        rc, out, err = run_script(path, "--system", hex(system), "--binsh", hex(binsh))
        assert rc == 0, out + err
        return extract_flag(out)
    raise AssertionError(cid)


def test_solve_all_crypto_pwn_end_to_end():
    post_json("/api/progress", {"done": []})
    accepted = 0
    for cid in NEW_IDS:
        flag = _solve(cid)
        assert flag and flag.startswith("flag{") and flag.endswith("}"), (cid, flag)
        st, j = post_json("/api/submit", {"flag": flag, "challenge_id": cid})
        assert st == 200 and j.get("ok") and j.get("status") == "accepted", (cid, flag, j)
        assert j.get("challenge_id") == cid, (cid, j)
        accepted += 1
        assert j["progress"]["count"] == accepted, (cid, j["progress"])
    prog = json.loads(fetch("/api/progress")[2])
    assert prog["count"] == 10 and prog["total"] == 54, prog
    nxt = json.loads(fetch("/api/next")[2])
    assert nxt["remaining"] == 54 - 10 and nxt["progress"]["total"] == 54, nxt
    for cid in NEW_IDS:
        st, _, body = fetch("/guide/%s" % cid)
        assert st == 200 and "知识点" in body and "答案" in body, cid
        j = json.loads(fetch("/guide/%s?format=json" % cid)[2])
        assert j["id"] == cid and j["answers"] and any(a.startswith("flag{") for a in j["answers"]), cid


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    try:
        for name, fn in tests:
            try:
                fn(); passed += 1; print("PASS  %s" % name)
            except Exception as e:
                failed.append((name, e)); print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    finally:
        try:
            proc.kill()
        except Exception:
            pass
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())