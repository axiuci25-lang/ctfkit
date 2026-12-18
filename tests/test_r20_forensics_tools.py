#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r20_forensics_tools.py — 第 20 轮 取证扩到 20（每子类 +1）：wav_meta / usb_history / html_comment_scan / auth_brute 行为测试。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r20-forensics-")


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def write(name, content: bytes):
    p = os.path.join(TMP, name)
    with open(p, "wb") as f:
        f.write(content)
    return p


def test_wav_meta():
    fmt = struct.pack("<HHIIHH", 1, 2, 44100, 176400, 4, 16)
    info_body = b"INFO" + b"INAM" + struct.pack("<I", 12) + b"flag_in_wav\x00" + b"ICMT" + struct.pack("<I", 6) + b"hello\x00"
    data = b"\x01\x02\x03\x04" * 2
    body = b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"LIST" + struct.pack("<I", len(info_body)) + info_body
    body += b"data" + struct.pack("<I", len(data)) + data
    wav = b"RIFF" + struct.pack("<I", len(body)) + body + b"hidden!"
    p = write("chal.wav", wav)
    j = run_json("forensics/wav_meta.py", "--file", p)
    assert j["ok"] and j["fmt"]["channels"] == 2 and j["fmt"]["sample_rate"] == 44100 and j["fmt"]["bits_per_sample"] == 16, j["fmt"]
    assert j["info"] == {"title": "flag_in_wav", "comment": "hello"}, j["info"]
    assert j["trailing_bytes"] == 7 and j["tail_hex"] == b"hidden!".hex(), j
    assert any("追加" in s for s in j["suspicious"]), j["suspicious"]
    # 非 WAV 报错码 1
    p2 = write("no.wav", b"NOPE" + b"\x00" * 20)
    code, out, _ = run("forensics/wav_meta.py", "--file", p2)
    assert code == 1 and json.loads(out)["ok"] is False, (code, out)


def test_usb_history():
    txt = (b"[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00\\1C6F654E5B1A&0]\r\n"
           b"\"FriendlyName\"=\"Kingston DataTraveler\"\r\n"
           b"USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer&Rev_2.0\\4C530001234567&0\r\n"
           b"USB\\VID_046D&PID_C52B\\5&1234\r\n")
    p = write("export.txt", txt)
    j = run_json("forensics/usb_history.py", "--file", p)
    assert j["ok"] and j["count"] == 3, j
    ser = {d["serial"]: d for d in j["devices"] if d["serial"]}
    assert set(ser) == {"1C6F654E5B1A", "4C530001234567"}, ser
    assert ser["1C6F654E5B1A"]["ven"] == "Kingston" and ser["1C6F654E5B1A"]["prod"] == "DataTraveler" and ser["1C6F654E5B1A"]["rev"] == "1.00", ser
    assert any(d["vid"] == "046D" and d["pid"] == "C52B" for d in j["devices"]), j["devices"]
    assert "1C6F654E5B1A" in j["serials"], j["serials"]
    # UTF-16LE（注册表 hive 里的字符串）也能抓到
    p2 = write("hive.bin", "USBSTOR\\Disk&Ven_Test&Prod_U16&Rev_9.9\\ABCD1234&0".encode("utf-16-le"))
    j2 = run_json("forensics/usb_history.py", "--file", p2)
    assert j2["count"] == 1 and j2["devices"][0]["serial"] == "ABCD1234" and j2["devices"][0]["ven"] == "Test", j2


def test_html_comment_scan():
    html = ("""<html><head><meta name="generator" content="hugo 0.1"><meta name="author" content="axiuci"></head>
<body><!-- flag{h1dd3n_c0mment} -->
<input type="hidden" name="debug" value="1">
<input type="text" name="user" value="bob">
<div style="display:none">secret=abc</div>
<span style="font-size:0">invisible</span>
<p>normal text ctf{in_body} and secret_word here</p></body></html>""").encode("utf-8")
    p = write("page.html", html)
    j = run_json("forensics/html_comment_scan.py", "--file", p)
    assert j["ok"] and j["comments"] == ["flag{h1dd3n_c0mment}"], j["comments"]
    assert j["hidden_inputs"] == [{"name": "debug", "value": "1"}], j["hidden_inputs"]
    assert len(j["hidden_blocks"]) == 2 and {h["tag"] for h in j["hidden_blocks"]} == {"div", "span"}, j["hidden_blocks"]
    assert any(m["name"] == "generator" and m["content"] == "hugo 0.1" for m in j["metas"]), j["metas"]
    assert sorted(j["flags"]) == ["ctf{in_body}", "flag{h1dd3n_c0mment}"], j["flags"]
    j2 = run_json("forensics/html_comment_scan.py", "--file", p, "--grep", "SECRET")
    assert len(j2["grep_hits"]) == 2 and all("secret" in g.lower() for g in j2["grep_hits"]), j2["grep_hits"]


def test_auth_brute():
    log = """Dec 17 10:00:01 host sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2
Dec 17 10:00:02 host sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2
Dec 17 10:00:03 host sshd[1]: Invalid user admin from 5.6.7.8 port 22
Dec 17 10:00:04 host sshd[1]: Failed password for invalid user admin from 5.6.7.8 port 22 ssh2
Dec 17 10:00:05 host sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2
Dec 17 10:00:06 host sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2
Dec 17 10:02:00 host sshd[2]: Accepted publickey for bob from 1.2.3.4 port 50000 ssh2
"""
    p = write("auth.log", log.encode())
    j = run_json("forensics/auth_brute.py", "--file", p)
    assert j["ok"] and j["failed_total"] == 5 and len(j["accepted"]) == 1, j
    assert j["top_ips"][0] == {"ip": "1.2.3.4", "count": 4}, j["top_ips"]
    assert j["top_users"][0] == {"user": "root", "count": 4}, j["top_users"]
    assert j["invalid_users"] == [{"user": "admin", "count": 1}]
    s = j["suspects"]
    assert len(s) == 1 and s[0]["ip"] == "1.2.3.4" and s[0]["failed"] == 4 and s[0]["accepted_after"] is True, s
    assert j["accepted"][0]["user"] == "bob" and j["accepted"][0]["method"] == "publickey" and j["accepted"][0]["ts"] == "Dec 17 10:02:00", j["accepted"]
    assert j["window"]["first"] == "Dec 17 10:00:01" and j["window"]["last"] == "Dec 17 10:02:00", j["window"]
    # 阈值调到 1 后 5.6.7.8（1 次失败）也算嫌疑；阈值 2 时只有 1.2.3.4
    j2 = run_json("forensics/auth_brute.py", "--file", p, "--threshold", "1")
    assert len(j2["suspects"]) == 2, j2["suspects"]
    assert len(run_json("forensics/auth_brute.py", "--file", p, "--threshold", "2")["suspects"]) == 1


def test_r20_forensics_help():
    for s in ("wav_meta", "usb_history", "html_comment_scan", "auth_brute"):
        code, out, err = run("forensics/%s.py" % s, "--help", with_json=False)
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, err[:200])
    assert run("forensics/wav_meta.py", "--file", os.path.join(TMP, "nope.wav"))[0] == 2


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