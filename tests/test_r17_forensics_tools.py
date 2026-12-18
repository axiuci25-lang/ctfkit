#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r17_forensics_tools.py — 第 17 轮 取证扩到 16：eml_parse / recycle_bin / b64_hunt / hexdump_peek 行为测试。"""
import base64
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r17-forensics-")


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


def test_eml_parse():
    att_b64 = base64.b64encode(b"attachment flag{eml_att}").decode()
    eml = ("From: a@evil.test\r\nTo: b@victim.test\r\nSubject: invoice flag{eml_subj}\r\n"
           "Date: Thu, 17 Dec 2026 10:00:00 +0800\r\nMessage-ID: <x@evil>\r\nMIME-Version: 1.0\r\n"
           "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\r\n"
           "--BOUND\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello body flag{eml_body}\r\n"
           "--BOUND\r\nContent-Type: text/plain; name=\"secret.txt\"\r\n"
           "Content-Disposition: attachment; filename=\"secret.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
           + att_b64 + "\r\n--BOUND--\r\n")
    p = tmp("mail.eml")
    open(p, "w", encoding="utf-8", newline="").write(eml)
    j = run_json("forensics/eml_parse.py", "--file", p)
    assert j["ok"] and "flag{eml_subj}" in j["headers"]["Subject"], j["headers"]
    assert j["headers"]["From"] == "a@evil.test" and j["headers"]["Message-ID"] == "<x@evil>", j["headers"]
    body_txt = " ".join(j["bodies"])
    assert "flag{eml_body}" in body_txt, j["bodies"]
    assert len(j["attachments"]) == 1 and j["attachments"][0]["filename"] == "secret.txt", j["attachments"]
    assert j["attachments"][0]["size"] == len(b"attachment flag{eml_att}"), j["attachments"][0]
    assert "flag{eml_att}" in j["attachments"][0]["text_preview"], j["attachments"][0]
    for f in ("flag{eml_subj}", "flag{eml_body}", "flag{eml_att}"):
        assert f in j["flags"], j["flags"]
    assert run("forensics/eml_parse.py", "--file", tmp("missing.eml"))[0] == 2


def test_recycle_bin():
    p = tmp("$IABCDEF.txt")
    raw = b"\x02" + b"\x00" * 7 + struct.pack("<Q", 4321) + struct.pack("<Q", 133500000000000000) \
        + "C:\\Users\\v\\flag.txt".encode("utf-16-le") + b"\x00\x00"
    open(p, "wb").write(raw)
    j = run_json("forensics/recycle_bin.py", "--file", p)
    assert j["ok"] and j["version"] == 2 and j["orig_size"] == 4321, j
    assert j["orig_path"] == "C:\\Users\\v\\flag.txt", repr(j["orig_path"])
    assert j["deleted_at"].startswith("202") and j["deleted_at"].endswith("UTC"), j["deleted_at"]
    open(tmp("random.bin"), "wb").write(b"\x07" * 64)
    code, out, _ = run("forensics/recycle_bin.py", "--file", tmp("random.bin"))
    assert code == 1 and json.loads(out)["ok"] is False
    open(tmp("short.bin"), "wb").write(b"\x02" + b"\x00" * 5)
    code, out, _ = run("forensics/recycle_bin.py", "--file", tmp("short.bin"))
    assert code == 1 and json.loads(out)["ok"] is False
    assert run("forensics/recycle_bin.py", "--file", tmp("missing_i.dat"))[0] == 2


def test_b64_hunt():
    hex_tok = b"flag{hex_hint}".hex()
    text = "note1: ZmxhZ3tiNjRfaGludH0=  and hex: %s  end" % hex_tok
    j = run_json("forensics/b64_hunt.py", "--text", text)
    assert j["ok"] and j["count"] >= 2, j
    b64s = [r for r in j["results"] if r["kind"] == "base64" and r["flag"] == "flag{b64_hint}"]
    assert b64s and b64s[0]["raw"] == "ZmxhZ3tiNjRfaGludH0=", j["results"]
    assert "flag{b64_hint}" in b64s[0]["decoded_preview"], b64s[0]
    hexs = [r for r in j["results"] if r["kind"] == "hex" and r["flag"] == "flag{hex_hint}"]
    assert hexs and hexs[0]["raw"] == hex_tok, j["results"]
    p = tmp("notes.txt")
    open(p, "w", encoding="utf-8").write("nothing encoded here: just plain english words")
    j2 = run_json("forensics/b64_hunt.py", "--file", p)
    assert j2["ok"] and j2["count"] == 0, j2["results"]
    tok = base64.b64encode(b"flag{too}").decode()
    j3 = run_json("forensics/b64_hunt.py", "--text", "short: %s x" % tok, "--min-len", "8")
    assert any(r["flag"] == "flag{too}" for r in j3["results"]), j3["results"]
    assert run("forensics/b64_hunt.py", "--file", tmp("nope.txt"))[0] == 2


def test_hexdump_peek():
    p = tmp("dump.bin")
    open(p, "wb").write(bytes(range(64)) + b"flag{hexdump_ok}")
    j = run_json("forensics/hexdump_peek.py", "--file", p, "--offset", "0x10", "--length", "16", "--width", "8")
    assert j["ok"] and j["offset"] == 16 and j["length"] == 16 and len(j["lines"]) == 2, j
    assert j["hex"] == bytes(range(16, 32)).hex(), j["hex"]
    assert j["lines"][0].startswith("00000010  ") and "10 11 12 13 14 15 16 17" in j["lines"][0], j["lines"]
    assert j["eof"] is False, j["eof"]
    j2 = run_json("forensics/hexdump_peek.py", "--file", p, "--offset", "64", "--length", "64")
    assert j2["eof"] is True and "flag{hexdump_ok}" in j2["ascii"] and j2["flag_like"] == ["flag{hexdump_ok}"], j2
    assert j2["printable_ratio"] == 1.0, j2["printable_ratio"]
    assert run("forensics/hexdump_peek.py", "--file", p, "--offset", "zz")[0] == 2
    assert run("forensics/hexdump_peek.py", "--file", tmp("missing.bin"))[0] == 2


def test_r17_forensics_help():
    for s in ("eml_parse", "recycle_bin", "b64_hunt", "hexdump_peek"):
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