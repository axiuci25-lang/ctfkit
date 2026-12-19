#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r45_academy_arena.py — 第 45 轮（v1.11.0）：新手学院数据源 + 靶场新篇试点（Reverse 5 + Misc 5）。

覆盖：
  * scripts/academy/academy.json：6 个二级方向（overview/web/reverse/misc 就绪，crypto/pwn 规划中），
    就绪方向各 6 步；每步字段完整；tools 全部存在于 manifest；challenges 全部存在于新篇题库；
  * 靶场 /challenges：44 关（原 34 + 新 10），新题分类 Reverse / Misc，路径 /challenge/<id>，不泄露 flag；
  * /challenge/<id> 页面与 /lab/file/<id>/<name> 附件下载：10 关全部可访问、附件类型正确；
  * 端到端可解性：测试脚本按题面只使用下载到的附件推出 flag（不读 _lab_guides / _arena 内部答案），
    逐关 POST /api/submit，10 关全部 accepted 且归属正确，进度 10/44；
  * 新篇题解 /guide/<id> 全部存在且包含答案；/api/next 总数 44。
"""
import ast
import base64
import io
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "scripts", "web", "lab", "vuln_lab.py")
ACADEMY = os.path.join(ROOT, "scripts", "academy", "academy.json")
MANIFEST = os.path.join(ROOT, "scripts", "manifest.json")
TMP = tempfile.mkdtemp(prefix="ctfkit-r45-")
NEW_IDS = ["rev_xor_gate", "rev_pyc_whisper", "rev_rc4_notebook", "rev_maze_key", "rev_base64_loop",
           "misc_png_tail", "misc_zero_width", "misc_brainfuck", "misc_morse_audio", "misc_zip_note"]


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


PORT = free_port()
BASE = "http://127.0.0.1:%d" % PORT
proc = subprocess.Popen([sys.executable, LAB, "--port", str(PORT),
                         "--progress-file", os.path.join(TMP, "progress.json"),
                         "--mistakes-file", os.path.join(TMP, "mistakes.json")],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
_t0 = time.time()
while time.time() - _t0 < 15:
    try:
        with urllib.request.urlopen(BASE + "/", timeout=1) as r:
            r.read()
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


def post_json(path, obj):
    req = urllib.request.Request(BASE + path, data=json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                                 headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, json.loads(r.read().decode("utf-8", "replace"))


# ── 学院数据源 ───────────────────────────────────────────────────────────────
def test_academy_json_schema_and_links():
    data = json.load(open(ACADEMY, encoding="utf-8"))
    dirs = data["directions"]
    assert [d["id"] for d in dirs] == ["overview", "web", "reverse", "misc", "crypto", "pwn"], [d["id"] for d in dirs]
    manifest = json.load(open(MANIFEST, encoding="utf-8"))
    tool_ids = {t["id"] for t in manifest["tools"]}
    arena_ids = {a["id"] for a in data["arena"]}
    assert len(data["arena"]) == 20 and set(NEW_IDS) <= arena_ids
    assert sum(1 for a in data["arena"] if a["direction"] == "reverse") == 5
    assert sum(1 for a in data["arena"] if a["direction"] == "misc") == 5
    for direction in ("reverse", "misc", "crypto", "pwn"):
        assert sum(1 for a in data["arena"] if a["direction"] == direction) == 5
    for d in dirs:
        assert d["name"] and d["tagline"] and d["status"] == "ready", d["id"]
        assert len(d["steps"]) == 6, (d["id"], len(d["steps"]))
        for i, st in enumerate(d["steps"], 1):
            assert st["n"] == i and len(st["title"]) >= 4 and len(st["body"]) >= 10, (d["id"], i)
            assert len(st["pitfall"]) >= 4, (d["id"], i)
            assert isinstance(st["tools"], list) and len(st["tools"]) >= 1, (d["id"], i)
            for tid in st["tools"]:
                assert tid in tool_ids, ("academy tool not in manifest", d["id"], tid)
            for cid in st.get("challenges", []):
                assert cid in arena_ids or cid in {"robots", "base64", "rot13", "sqli_union", "sqli_err", "sqli_post",
                                                   "sqli_json", "sqli_bool", "sqli_time"}, (d["id"], cid)
    # 六步里的挑战引用覆盖到全部 10 道新题
    referenced = set()
    for d in dirs:
        for st in d["steps"]:
            referenced |= set(st.get("challenges", []))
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
        assert c["category"] in ("Reverse", "Misc")
        assert len(c["story"]) >= 12 and len(c["hint"]) >= 8 and c["guide"] == "/guide/%s" % cid
    assert "flag{" not in body
    home = fetch("/")[2]
    assert "共 <b>54</b> 个关卡" in home and "Reverse" in home and "Misc" in home
    assert "flag{" not in home


def test_challenge_pages_and_attachments():
    for cid in NEW_IDS:
        st, _, body = fetch("/challenge/%s" % cid)
        assert st == 200 and ("新篇" in body) and ("/lab/file/%s/" % cid) in body and ("/guide/%s" % cid) in body, cid
        assert not re.search(r"flag\{[a-z0-9_]+\}", body), ("页面不应直接泄露 flag", cid)
    # 附件下载头与魔数
    st, hd, data = fetch_raw("/lab/file/misc_png_tail/photo.png")
    assert st == 200 and data[:8] == b"\x89PNG\r\n\x1a\n" and "attachment" in hd.get("Content-Disposition", "")
    st, _, data = fetch_raw("/lab/file/misc_morse_audio/radio.wav")
    assert st == 200 and data[:4] == b"RIFF" and data[8:12] == b"WAVE"
    st, _, data = fetch_raw("/lab/file/misc_zip_note/secret.zip")
    assert st == 200 and zipfile.ZipFile(io.BytesIO(data)).comment == b"zip_c0mm3nt_0k"
    st, _, _ = fetch_raw("/lab/file/rev_xor_gate/nope.txt")
    assert st == 404
    st, _, _ = fetch("/challenge/no_such_arena_level")
    assert st == 404


# ── 端到端：只用附件推出 flag 再提交 ────────────────────────────────────────
def _solve(cid):
    if cid == "rev_xor_gate":
        src = fetch("/lab/file/rev_xor_gate/gate.py")[2]
        enc = bytes.fromhex(re.search(r'bytes\.fromhex\("([0-9a-f]+)"\)', src).group(1))
        key = enc[0] ^ ord("f")
        return bytes(b ^ key for b in enc).decode()
    if cid == "rev_pyc_whisper":
        raw = fetch_raw("/lab/file/rev_pyc_whisper/checker.pyc")[2]
        import marshal
        code = marshal.loads(raw[16:])
        found = []
        def walk(co):
            for k in co.co_consts:
                if isinstance(k, str):
                    found.append(k)
                elif hasattr(k, "co_consts"):
                    walk(k)
        walk(code)
        b64 = [x for x in found if re.fullmatch(r"[A-Za-z0-9+/=]{8,}", x)][0]
        return "flag{%s}" % base64.b64decode(b64).decode()
    if cid == "rev_rc4_notebook":
        nb = fetch("/lab/file/rev_rc4_notebook/notebook.py")[2]
        cipher = bytes.fromhex(fetch("/lab/file/rev_rc4_notebook/cipher.txt")[2].strip())
        key = re.search(r'KEY = b"([^"]+)"', nb).group(1).encode()
        S = list(range(256)); j = 0
        for i in range(256):
            j = (j + S[i] + key[i % len(key)]) & 255
            S[i], S[j] = S[j], S[i]
        i = j = 0; out = bytearray()
        for ch in cipher:
            i = (i + 1) & 255; j = (j + S[i]) & 255
            S[i], S[j] = S[j], S[i]
            out.append(ch ^ S[(S[i] + S[j]) & 255])
        return bytes(out).decode()
    if cid == "rev_maze_key":
        src = fetch("/lab/file/rev_maze_key/maze.py")[2]
        maze = ast.literal_eval(re.search(r"MAZE = ('.*?')\n", src, re.S).group(1))
        grid = [list(r) for r in maze.strip("\n").split("\n")]
        sr = sc = er = ec = 0
        for r, row in enumerate(grid):
            for c2, ch in enumerate(row):
                if ch == "S": sr, sc = r, c2
                elif ch == "E": er, ec = r, c2
        from collections import deque
        q = deque([(sr, sc, "")]); seen = {(sr, sc)}; sol = None
        while q:
            r, c2, p = q.popleft()
            if (r, c2) == (er, ec):
                sol = p; break
            for ch, dr, dc in (("U", -1, 0), ("D", 1, 0), ("L", 0, -1), ("R", 0, 1)):
                nr, nc = r + dr, c2 + dc
                if 0 <= nr < len(grid) and 0 <= nc < len(grid[0]) and grid[nr][nc] != "#" and (nr, nc) not in seen:
                    seen.add((nr, nc)); q.append((nr, nc, p + ch))
        assert sol, "maze should be solvable"
        script = os.path.join(TMP, "maze.py")
        open(script, "w", encoding="utf-8").write(src)
        p = subprocess.run([sys.executable, script, sol], capture_output=True, text=True, timeout=10)
        assert p.returncode == 0, p.stdout + p.stderr
        return p.stdout.strip()
    if cid == "rev_base64_loop":
        src = fetch("/lab/file/rev_base64_loop/layer.py")[2]
        target = re.search(r'TARGET = "([^"]+)"', src).group(1)
        return "flag{%s}" % base64.b64decode(target).decode()[::-1]
    if cid == "misc_png_tail":
        raw = fetch_raw("/lab/file/misc_png_tail/photo.png")[2]
        tail = raw[raw.rindex(b"IEND") + 8:].decode("utf-8", "replace")
        return "flag{%s}" % re.search(r"[a-z0-9_]{8,}", tail).group(0)
    if cid == "misc_zero_width":
        txt = fetch("/lab/file/misc_zero_width/notice.txt")[2]
        bits = "".join("0" if ch == "\u200b" else "1" for ch in txt if ch in "\u200b\u200c")
        token = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8)).decode()
        return "flag{%s}" % token
    if cid == "misc_brainfuck":
        code = fetch("/lab/file/misc_brainfuck/spell.bf")[2]
        tape = [0] * 30000; ptr = pc = 0; out = []
        while pc < len(code):
            ch = code[pc]
            if ch == "+": tape[ptr] = (tape[ptr] + 1) % 256
            elif ch == "-": tape[ptr] = (tape[ptr] - 1) % 256
            elif ch == ">": ptr += 1
            elif ch == "<": ptr -= 1
            elif ch == ".": out.append(chr(tape[ptr]))
            elif ch == "[" and tape[ptr] == 0:
                depth = 1; pc += 1
                while pc < len(code) and depth:
                    if code[pc] == "[": depth += 1
                    elif code[pc] == "]": depth -= 1
                    pc += 1
                continue
            elif ch == "]" and tape[ptr] != 0:
                depth = 1; pc -= 1
                while pc >= 0 and depth:
                    if code[pc] == "]": depth += 1
                    elif code[pc] == "[": depth -= 1
                    pc -= 1
                continue
            pc += 1
        return "flag{%s}" % "".join(out).strip()
    if cid == "misc_morse_audio":
        wav = os.path.join(TMP, "radio.wav")
        open(wav, "wb").write(fetch_raw("/lab/file/misc_morse_audio/radio.wav")[2])
        p = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "misc", "morse_audio.py"),
                            "--file", wav, "--json"], capture_output=True, text=True, timeout=15)
        assert p.returncode == 0, p.stderr
        j = json.loads(p.stdout)
        assert j["ok"] and j["text"].strip(), j
        return "flag{%s}" % j["text"].strip().lower()
    if cid == "misc_zip_note":
        raw = fetch_raw("/lab/file/misc_zip_note/secret.zip")[2]
        comment = zipfile.ZipFile(io.BytesIO(raw)).comment.decode()
        return "flag{%s}" % comment
    raise AssertionError(cid)


def test_solve_all_new_challenges_end_to_end():
    post_json("/api/progress", {"done": []})
    accepted = 0
    for cid in NEW_IDS:
        flag = _solve(cid)
        assert flag.startswith("flag{") and flag.endswith("}"), (cid, flag)
        st, j = post_json("/api/submit", {"flag": flag, "challenge_id": cid})
        assert st == 200 and j.get("ok") and j.get("status") == "accepted", (cid, flag, j)
        assert j.get("challenge_id") == cid, (cid, j)
        accepted += 1
        assert j["progress"]["count"] == accepted, (cid, j["progress"])
    prog = json.loads(fetch("/api/progress")[2])
    assert prog["count"] == 10 and prog["total"] == 54, prog
    nxt = json.loads(fetch("/api/next")[2])
    assert nxt["remaining"] == 54 - 10 and nxt["progress"]["total"] == 54, nxt
    # 新篇题解全部 200 且含正确答案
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