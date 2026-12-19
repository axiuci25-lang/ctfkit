#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r40_builtin_dicts.py — 第 40 轮（v1.9.1）：哈希检测 / 目录探测内置字典（补丁版）。

覆盖：
  1. scripts/dicts/passwords.txt + dirs.txt 存在、>=1000 条、去重保序、只含 ASCII，loader 忽略注释/空行
  2. hash_id：不传 --wordlist 自动用内置弱口令字典；自定义词表优先；--no-builtin 关闭
  3. hash_crack：不传 --wordlist/--file 自动用内置字典；--no-builtin 恢复缺词报错；自定义优先
  4. dir_scan：默认内置目录字典（词数=647）；--wordlist 自定义优先；--no-builtin 报错
  5. dir_bust：默认内置目录字典；--words 自定义优先；--no-builtin 报错
  6. 四个脚本 --help 均列出 --no-builtin；packaging/resources/scripts/dicts 与 scripts/dicts 同步
"""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
DICTS = os.path.join(SCRIPTS, "dicts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r40-")


def load_dicts_mod():
    spec = importlib.util.spec_from_file_location("ctfkit_dicts", os.path.join(SCRIPTS, "_dicts.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(script, *args, timeout=120):
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0, timeout=120):
    code, out, err = run(script, *(list(args) + ["--json"]), timeout=timeout)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, code, body):
        phrase = {200: b"OK", 403: b"Forbidden", 404: b"Not Found"}.get(code, b"OK")
        head = (b"HTTP/1.0 " + str(code).encode() + b" " + phrase + b"\r\nContent-Length: " +
                str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n")
        self.wfile.write(head + body)
        self.close_connection = True

    def do_GET(self):
        path = self.path.split("?")[0]
        routes = {"/admin": (200, b"ADMIN_PAGE"), "/secret": (403, b"no"),
                  "/secret.txt": (200, b"SECRET_TEXT"), "/robots.txt": (200, b"User-agent: *")}
        code, body = routes.get(path, (404, b"not found"))
        self._reply(code, body)


def start_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def test_dicts_files_quality_and_loader():
    mod = load_dicts_mod()
    pw_file = os.path.join(DICTS, "passwords.txt")
    dir_file = os.path.join(DICTS, "dirs.txt")
    assert os.path.isfile(pw_file) and os.path.isfile(dir_file), "missing dicts/*.txt"
    raw_pw = open(pw_file, encoding="utf-8").read().splitlines()
    raw_dir = open(dir_file, encoding="utf-8").read().splitlines()
    pw = mod.load_passwords()
    dirs = mod.load_dirs()
    assert len(pw) >= 500 and len(dirs) >= 500 and len(pw) + len(dirs) >= 1000, (len(pw), len(dirs))
    assert len(pw) == len(set(pw)) and len(dirs) == len(set(dirs)), "字典未去重"
    assert all(w and not w.startswith("#") and w == w.strip() and all(ord(c) < 128 for c in w) for w in pw + dirs)
    assert "password" in pw and "123456" in pw and "admin123" in pw
    assert "admin" in dirs and "robots.txt" in dirs and ".git/HEAD" in dirs and "phpmyadmin/" in dirs
    assert len(raw_pw) + len(raw_dir) >= len(pw) + len(dirs)
    # loader：注释/空行/前后空白/重复项
    tmp = os.path.join(TMP, "loader.txt")
    open(tmp, "w", encoding="utf-8").write("# comment\n\n  b  \na\nb\n c \n")
    assert mod.read_words(tmp) == ["b", "a", "c"], mod.read_words(tmp)
    assert mod.read_words(os.path.join(TMP, "nope.txt")) == []
    assert mod.source_label("builtin") == "内置字典"


def test_hash_id_auto_builtin_and_custom_priority():
    mod = load_dicts_mod()
    pw = mod.load_passwords()
    h = hashlib.md5(b"password").hexdigest()
    j = run_json("crypto/hash_id.py", "--hash", h)
    assert j["dict"]["source"] == "builtin" and j["dict"]["words"] == len(pw), j["dict"]
    assert any(c["algo"] == "md5" and c["word"] == "password" for c in j["cracked"]), j["cracked"]
    # 自定义 --wordlist 优先于内置，即使词不在内置里也能命中
    word = "zz_custom_only_word_42"
    h2 = hashlib.sha256(word.encode()).hexdigest()
    j2 = run_json("crypto/hash_id.py", "--hash", h2, "--wordlist", "nope,%s" % word)
    assert j2["dict"]["source"] == "custom" and j2["dict"]["words"] == 2, j2["dict"]
    assert j2["cracked"] and j2["cracked"][0]["algo"] == "sha256" and j2["cracked"][0]["word"] == word, j2["cracked"]
    # --no-builtin：不自动加载，只识别不校验
    j3 = run_json("crypto/hash_id.py", "--hash", h, "--no-builtin")
    assert j3["dict"]["source"] == "none" and j3["cracked"] == [], j3
    assert any("禁用内置字典" in n for n in j3["notes"]), j3["notes"]


def test_hash_crack_auto_builtin_and_no_builtin():
    mod = load_dicts_mod()
    pw = mod.load_passwords()
    h = hashlib.md5(b"password").hexdigest()
    j = run_json("crypto/hash_crack.py", "--hash", h)
    assert j["ok"] and j["found"] and j["plaintext"] == "password" and j["dict_source"] == "builtin", j
    assert j["total"] == len(pw) and j["tried"] <= len(pw), j
    # 自定义优先且去重
    jc = run_json("crypto/hash_crack.py", "--hash", h, "--wordlist", "nope,nope,password,other")
    assert jc["found"] and jc["plaintext"] == "password" and jc["dict_source"] == "custom" and jc["total"] == 3, jc
    # --no-builtin 时恢复旧行为：没词表报错退出 2
    j0 = run_json("crypto/hash_crack.py", "--hash", h, "--no-builtin", expect=2)
    assert j0["ok"] is False and "内置字典" in j0["error"], j0
    jok = run_json("crypto/hash_crack.py", "--hash", h, "--no-builtin", "--wordlist", "password")
    assert jok["found"] and jok["dict_source"] == "custom", jok


def test_dir_scan_auto_builtin_custom_and_no_builtin():
    mod = load_dicts_mod()
    dirs = mod.load_dirs()
    srv, base = start_server()
    try:
        # --max 200：只扫前 200 条内置词（内置词按常见度排序，admin 第 1、robots.txt 约第 117），验证默认内置来源
        j = run_json("web/00_recon/dir_scan.py", "--url", base, "--max", "200", "--threads", "8")
        assert j["dict_source"] == "builtin" and j["words"] == len(dirs), (j["dict_source"], j["words"], len(dirs))
        assert j["requests"] == 201, j["requests"]
        found = {x["path"] for x in j["found"]}
        assert "admin" in found and "robots.txt" in found, found
        # 自定义词表优先（2 个词 + 1 个基线 = 3 次请求）
        wl = os.path.join(TMP, "dir_words.txt")
        open(wl, "w", encoding="utf-8").write("admin\nnope_zz\n")
        j2 = run_json("web/00_recon/dir_scan.py", "--url", base, "--wordlist", wl)
        assert j2["dict_source"] == "custom" and j2["words"] == 2 and j2["requests"] == 3, j2
        assert [x["path"] for x in j2["found"]] == ["admin"], j2["found"]
        # --no-builtin 且没给词表 → 退出 2
        code, out, err = run("web/00_recon/dir_scan.py", "--url", base, "--no-builtin")
        assert code == 2, (code, out[-200:], err[-200:])
    finally:
        srv.shutdown()
        srv.server_close()


def test_dir_bust_auto_builtin_custom_and_no_builtin():
    mod = load_dicts_mod()
    dirs = mod.load_dirs()
    srv, base = start_server()
    try:
        j = run_json("automation/dir_bust.py", "--url", base, "--workers", "32")
        assert j["ok"] and j["dict_source"] == "builtin" and j["scanned"] == len(dirs), j
        words = {h["word"] for h in j["hits"]}
        assert "admin" in words and "secret" in words and "robots.txt" in words, words
        # 自定义 --words 保持原有语义（优先于内置）
        j2 = run_json("automation/dir_bust.py", "--url", base, "--words", "admin,abc")
        assert j2["dict_source"] == "custom" and j2["scanned"] == 2 and j2["hit_count"] == 1, j2
        j2b = run_json("automation/dir_bust.py", "--url", base, "--words", "admin,secret")
        assert j2b["dict_source"] == "custom" and j2b["hit_count"] == 2, j2b
        # --no-builtin 且没给 --words/--wordlist → 退出 2 + ok=false
        j0 = run_json("automation/dir_bust.py", "--url", base, "--no-builtin", expect=2)
        assert j0["ok"] is False and "内置目录字典" in j0["error"], j0
    finally:
        srv.shutdown()
        srv.server_close()


def test_help_flags_and_packaging_sync():
    for script in ("crypto/hash_id.py", "crypto/hash_crack.py", "web/00_recon/dir_scan.py", "automation/dir_bust.py"):
        code, out, err = run(script, "--help")
        assert code == 0 and "--no-builtin" in out, (script, code, out[:200], err[:200])
    pkg_dicts = os.path.join(ROOT, "packaging", "resources", "scripts", "dicts")
    if os.path.isdir(os.path.join(ROOT, "packaging", "resources")):
        for name in ("passwords.txt", "dirs.txt"):
            a = os.path.join(DICTS, name)
            b = os.path.join(pkg_dicts, name)
            assert os.path.isfile(b), "packaging 缺少字典: " + b
            assert hashlib.sha256(open(a, "rb").read()).hexdigest() == hashlib.sha256(open(b, "rb").read()).hexdigest(), name
        for name in ("_dicts.py", "crypto/hash_id.py", "crypto/hash_crack.py", "web/00_recon/dir_scan.py", "automation/dir_bust.py"):
            a = os.path.join(SCRIPTS, name)
            b = os.path.join(ROOT, "packaging", "resources", "scripts", name)
            assert os.path.isfile(b) and open(a, "rb").read() == open(b, "rb").read(), "packaging 未同步: " + name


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