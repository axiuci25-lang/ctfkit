#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r16_forensics_tools.py — 第 16 轮 取证加深 4 个脚本的行为测试（doc_meta / git_recover / sqlite_dump / pdf_text）。"""
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r16-forensics-")


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def tmp(name):
    return os.path.join(TMP, name)


def test_doc_meta():
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        z.writestr("docProps/core.xml",
                   '<?xml version="1.0"?><cp:coreProperties xmlns:cp="x" xmlns:dc="y" xmlns:dcterms="z">'
                   "<dc:creator>Alice</dc:creator><cp:lastModifiedBy>Evil</cp:lastModifiedBy>"
                   "<dcterms:created>2026-12-17T08:00:00Z</dcterms:created><dc:title>Report flag{doc_meta}</dc:title>"
                   "</cp:coreProperties>")
        z.writestr("docProps/app.xml", "<Properties><Application>Microsoft Office Word</Application><Company>ACME</Company></Properties>")
        z.writestr("word/document.xml", "<w:document/>")
    p = tmp("report.docx")
    open(p, "wb").write(bio.getvalue())
    j = run_json("forensics/doc_meta.py", "--file", p)
    assert j["ok"] and j["kind"] == "ooxml", j
    f = j["fields"]
    assert f["creator"] == "Alice" and f["lastModifiedBy"] == "Evil" and f["Application"] == "Microsoft Office Word", f
    assert "flag{doc_meta}" in j["flags"], j["flags"]
    pdf = tmp("secret.pdf")
    open(pdf, "wb").write(b"%PDF-1.4\n1 0 obj\n<< /Author (Bob) /Producer (Skia/PDF) /CreationDate (D:20261217) >>\nendobj\n%%EOF")
    j2 = run_json("forensics/doc_meta.py", "--file", pdf)
    assert j2["kind"] == "pdf" and j2["fields"]["Author"] == "Bob" and "Creator" not in j2["fields"], j2
    assert "Producer" in j2["fields"] and j2["fields"]["CreationDate"] == "D:20261217", j2["fields"]
    open(tmp("plain.bin"), "wb").write(b"hello world" * 10)
    code, out, _ = run("forensics/doc_meta.py", "--file", tmp("plain.bin"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("forensics/doc_meta.py", "--file", tmp("missing.docx"))[0] == 2


def git_obj(kind: str, body: bytes) -> bytes:
    return zlib.compress(b"%s %d\x00" % (kind.encode(), len(body)) + body)


def test_git_recover():
    proj = tmp("proj"); os.makedirs(os.path.join(proj, ".git", "objects", "aa"), exist_ok=True)
    os.makedirs(os.path.join(proj, ".git", "objects", "bb"), exist_ok=True)
    os.makedirs(os.path.join(proj, ".git", "logs"), exist_ok=True)
    commit_body = b"tree 0000000000000000000000000000000000000000\nauthor a <a@b> 1 +0800\ncommitter a <a@b> 1 +0800\n\ninitial commit\n"
    open(os.path.join(proj, ".git", "objects", "aa", "1" * 38), "wb").write(git_obj("commit", commit_body))
    blob_body = b"hello this is the deleted secret flag{git_blob}\n"
    open(os.path.join(proj, ".git", "objects", "bb", "2" * 38), "wb").write(git_obj("blob", blob_body))
    open(os.path.join(proj, ".git", "HEAD"), "w").write("ref: refs/heads/master\n")
    open(os.path.join(proj, ".git", "logs", "HEAD"), "w").write("0000000 1111111 a <a@b> 1700000000 +0800\tcommit (initial): initial commit\n")
    j = run_json("forensics/git_recover.py", "--dir", proj)
    assert j["ok"] and j["by_type"] == {"commit": 1, "blob": 1}, j["by_type"]
    assert j["commits"][0]["message"] == "initial commit" and j["commits"][0]["hash"].startswith("aa"), j["commits"]
    assert any(f["flag"] == "flag{git_blob}" for f in j["flags"]), j["flags"]
    assert j["reflog"] and "initial commit" in j["reflog"][0], j["reflog"]
    assert "refs/heads/master" in j["refs"]["HEAD"], j["refs"]
    j2 = run_json("forensics/git_recover.py", "--git-dir", os.path.join(proj, ".git"))
    assert j2["by_type"] == j["by_type"], j2["by_type"]
    os.makedirs(tmp("notgit"), exist_ok=True)
    assert run("forensics/git_recover.py", "--dir", tmp("notgit"))[0] == 2
    assert run("forensics/git_recover.py", "--dir", tmp("missing_dir"))[0] == 2


def test_sqlite_dump():
    p = tmp("chat.db")
    if os.path.exists(p):
        os.remove(p)
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, secret TEXT)")
    con.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT)")
    con.execute("INSERT INTO users VALUES (1,'alice','hello world')")
    con.execute("INSERT INTO users VALUES (2,'bob','flag{sqlite_flag}')")
    con.execute("INSERT INTO logs VALUES (1,'login ok')")
    con.commit(); con.close()
    j = run_json("forensics/sqlite_dump.py", "--file", p)
    assert j["ok"] and j["table_count"] == 2, j
    tabs = {t["name"]: t for t in j["tables"]}
    assert tabs["users"]["rows"] == 2 and tabs["users"]["columns"] == ["id", "name", "secret"], tabs
    fl = {(f["table"], f["column"], f["flag"]) for f in j["flags"]}
    assert ("users", "secret", "flag{sqlite_flag}") in fl, j["flags"]
    j2 = run_json("forensics/sqlite_dump.py", "--file", p, "--table", "users", "--grep", "bob")
    rows = j2["samples"]["users"]
    assert len(rows) == 1 and rows[0]["name"] == "bob" and rows[0]["secret"] == "flag{sqlite_flag}", rows
    assert "logs" not in j2["samples"], j2["samples"]
    open(tmp("not.db"), "wb").write(b"this is not sqlite" * 8)
    code, out, _ = run("forensics/sqlite_dump.py", "--file", tmp("not.db"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("forensics/sqlite_dump.py", "--file", tmp("missing.db"))[0] == 2


def test_pdf_text():
    s1 = b"BT (Hello PDF flag{plain_pdf}) Tj ET"
    s2 = zlib.compress(b"BT (hidden zlib text flag{zlib_pdf}) Tj ET")
    pdf = (b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(s1)).encode() + b" >>\nstream\n" + s1 + b"\nendstream\nendobj\n"
           b"2 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + s2 + b"\nendstream\nendobj\n%%EOF")
    p = tmp("chal.pdf")
    open(p, "wb").write(pdf)
    j = run_json("forensics/pdf_text.py", "--file", p)
    assert j["ok"] and j["stream_count"] == 2 and j["zlib_ok"] == 1, j
    texts = " | ".join(t["text"] for t in j["texts"])
    assert "flag{plain_pdf}" in texts and "flag{zlib_pdf}" in texts, texts
    assert set(j["flags"]) == {"flag{plain_pdf}", "flag{zlib_pdf}"}, j["flags"]
    j2 = run_json("forensics/pdf_text.py", "--file", p, "--grep", "hidden")
    assert len(j2["texts"]) == 1 and "zlib_pdf" in j2["texts"][0]["text"] and j2["texts"][0]["compressed"] is True, j2["texts"]
    open(tmp("not.pdf"), "wb").write(b"plain text, no pdf header")
    code, out, _ = run("forensics/pdf_text.py", "--file", tmp("not.pdf"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("forensics/pdf_text.py", "--file", tmp("missing.pdf"))[0] == 2


def test_r16_forensics_help():
    for s in ("doc_meta", "git_recover", "sqlite_dump", "pdf_text"):
        code, out, err = run("forensics/%s.py" % s, "--help", with_json=False)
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