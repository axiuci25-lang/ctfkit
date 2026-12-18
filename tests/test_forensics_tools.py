#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_forensics_tools.py — 第 14 轮 取证方向 4 个脚本的行为测试（browser_history / timeline / archive_check / carve）。"""
import gzip
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-forensics-")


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


def test_browser_history_chromium():
    p = tmp("History")
    if os.path.exists(p):
        os.remove(p)
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)")
    con.execute("CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT, total_bytes INTEGER, start_time INTEGER)")
    con.execute("INSERT INTO urls VALUES (1,'https://example.com/','Example',3,13350000000000000)")
    con.execute("INSERT INTO urls VALUES (2,'https://ctf.test/flag','Flag Page',9,13350000600000000)")
    con.execute("INSERT INTO downloads VALUES (1,'C:/Users/v/Downloads/secret.zip','https://ctf.test/secret.zip',12345,13350000700000000)")
    con.commit(); con.close()
    j = run_json("forensics/browser_history.py", "--file", p)
    assert j["ok"] and j["kind"] == "chromium" and j["url_count"] == 2, j
    assert j["urls"][0]["url"] == "https://ctf.test/flag" and j["urls"][0]["visits"] == 9, j["urls"]
    assert all(u["last_visit"].startswith("20") and "UTC" in u["last_visit"] for u in j["urls"]), j["urls"]
    assert j["downloads"] and j["downloads"][0]["target_path"].endswith("secret.zip") and j["downloads"][0]["bytes"] == 12345, j["downloads"]


def test_browser_history_firefox():
    p = tmp("places.sqlite")
    if os.path.exists(p):
        os.remove(p)
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER, hidden INTEGER)")
    con.execute("INSERT INTO moz_places VALUES (1,'https://mozilla.org/','Mozilla',5,1700000000000000,0)")
    con.commit(); con.close()
    j = run_json("forensics/browser_history.py", "--file", p)
    assert j["ok"] and j["kind"] == "firefox" and j["urls"][0]["url"] == "https://mozilla.org/", j
    code, out, _ = run("forensics/browser_history.py", "--file", tmp("not_a_db.bin")) if open(tmp("not_a_db.bin"), "wb").write(b"\x00\x01garbage" * 20) else (0, "", "")
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("forensics/browser_history.py", "--file", tmp("missing.sqlite"))[0] == 2


def test_timeline():
    d = tmp("evidence")
    os.makedirs(os.path.join(d, "sub"), exist_ok=True)
    files = {"a.txt": 1000000000, "c.log": 1100000000, "sub/b.png": 1200000000}
    for rel, mt in files.items():
        fp = os.path.join(d, rel)
        open(fp, "w").write("x" * (10 + len(rel)))
        os.utime(fp, (mt, mt))
    j = run_json("forensics/timeline.py", "--dir", d, "--limit", "0")
    assert j["ok"] and j["count"] == 3, j
    assert [e["path"] for e in j["events"]] == ["a.txt", "c.log", "sub/b.png"], j["events"]
    j2 = run_json("forensics/timeline.py", "--dir", d, "--sort", "desc", "--limit", "1")
    assert len(j2["events"]) == 1 and j2["events"][0]["path"] == "sub/b.png", j2
    exts = {e["ext"] for e in j["ext_stats"]}
    assert {".txt", ".log", ".png"} <= exts, j["ext_stats"]
    assert run("forensics/timeline.py", "--dir", tmp("nodir"))[0] == 2


def make_zip_bytes():
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("flag.txt", "flag{zip_ok}")
        z.writestr("readme.txt", "hello")
        z.comment = b"zip-comment"
    return bio.getvalue()


def test_archive_check():
    z = make_zip_bytes()
    p = tmp("clean.zip"); open(p, "wb").write(z)
    j = run_json("forensics/archive_check.py", "--file", p)
    assert j["ok"] and j["kind"] == "zip" and j["details"]["member_count"] == 2 and j["details"]["comment"] == "zip-comment", j
    assert j["issues"] == [], j["issues"]
    p2 = tmp("trailing.zip"); open(p2, "wb").write(z + b"hint{tail_here}")
    j2 = run_json("forensics/archive_check.py", "--file", p2)
    assert j2["details"]["trailing_bytes"] == 15 and any("粘着" in i for i in j2["issues"]), j2
    p3 = tmp("prefix.zip"); open(p3, "wb").write(b"JUNK" * 4 + z)
    j3 = run_json("forensics/archive_check.py", "--file", p3)
    assert j3["details"]["prefix_bytes"] == 16 and any("前缀" in i for i in j3["issues"]), j3
    g = gzip.compress(b"hello gzip content " * 10)
    p4 = tmp("a.gz"); open(p4, "wb").write(g)
    j4 = run_json("forensics/archive_check.py", "--file", p4)
    assert j4["kind"] == "gzip" and j4["details"]["decompressed_bytes"] == 190 and j4["issues"] == [], j4
    p5 = tmp("trunc.gz"); open(p5, "wb").write(g[:-10])
    j5 = run_json("forensics/archive_check.py", "--file", p5)
    assert j5["ok"] is True and any("解压失败" in i for i in j5["issues"]), j5
    p6 = tmp("mystery.bin"); open(p6, "wb").write(b"random bytes no magic" * 5)
    code, out, _ = run("forensics/archive_check.py", "--file", p6)
    assert code == 1 and json.loads(out)["ok"] is False


def test_carve():
    png = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"DATA" * 8 + b"IEND\xaeB`\x82"
    pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF"
    z = make_zip_bytes()
    blob = b"JUNKJUNK" + png + b"\xaa\xbb" + pdf + b"\x00" * 4 + z + b"TAIL"
    p = tmp("dump.bin"); open(p, "wb").write(blob)
    j = run_json("forensics/carve.py", "--file", p)
    assert j["ok"] and j["count"] >= 3, j
    types = [f["type"] for f in j["found"]]
    for want in ("png", "pdf", "zip"):
        assert want in types, types
    f0 = j["found"][0]
    assert f0["type"] == "png" and f0["offset"] == 8 and f0["size"] == len(png) and f0["complete"] is True, f0
    zf = [f for f in j["found"] if f["type"] == "zip"][0]
    assert zf["size"] == len(z) and zf["complete"] is True, zf
    outdir = tmp("carved")
    j2 = run_json("forensics/carve.py", "--file", p, "--extract", outdir)
    assert j2["extracted"] == j2["count"] and len(os.listdir(outdir)) == j2["count"], j2
    got = open(os.path.join(outdir, [fn for fn in os.listdir(outdir) if fn.endswith(".png")][0]), "rb").read()
    assert got == png, "导出 PNG 应与原片一致"
    assert run("forensics/carve.py", "--file", tmp("missing.bin"))[0] == 2


def test_forensics_help():
    for s in ("browser_history", "timeline", "archive_check", "carve"):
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