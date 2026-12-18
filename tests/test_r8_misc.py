#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r8_misc.py — 第 8 轮 Misc 扩展 5 个脚本行为测试（jpg_exif / pdf_probe / wav_lsb / stego_bits / morse_audio）。"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r8-misc-")


def run(script, *args, timeout=120):
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args, "--json")
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def tmp(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def make_wav(samples, rate=8000, channels=1, bits=16):
    raw = b"".join(struct.pack("<h", max(-32768, min(32767, int(s)))) for s in samples) if bits == 16 else bytes(samples)
    fmt = struct.pack("<HHIIHH", 1, channels, rate, rate * channels * bits // 8, channels * bits // 8, bits)
    body = b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(raw)) + raw
    return b"RIFF" + struct.pack("<I", len(body)) + body


def make_jpeg():
    # IFD0：Make=ACME\0、Model=X100\0（数据区紧跟 2+2*12+4=30 字节之后，tiff 内偏移 38 / 43）
    tiff = bytearray(b"II" + struct.pack("<H", 42) + struct.pack("<I", 8))
    tiff += struct.pack("<H", 2)
    tiff += struct.pack("<HHII", 0x010F, 2, 5, 38)
    tiff += struct.pack("<HHII", 0x0110, 2, 6, 43)
    tiff += struct.pack("<I", 0)
    tiff += b"ACME\x00" + b"X100\x00"
    app1 = b"Exif\x00\x00" + bytes(tiff)
    out = bytearray(b"\xFF\xD8")
    out += b"\xFF\xE1" + struct.pack(">H", len(app1) + 2) + app1
    com = b"hello comment"
    out += b"\xFF\xFE" + struct.pack(">H", len(com) + 2) + com
    out += b"\xFF\xDA" + struct.pack(">H", 2 + 4) + b"\x01\x01\x00\x00"
    out += b"\x12\x34\x56\x78"
    out += b"\xFF\xD9" + b"FLAG{tail_stuff}"
    return bytes(out)


def test_misc_jpg_exif_parse():
    p = tmp("jpg/exif.jpg")
    open(p, "wb").write(make_jpeg())
    j = run_json("misc/jpg_exif.py", "--file", p)
    assert j["exif"]["Make"] == "ACME" and j["exif"]["Model"] == "X100", j["exif"]
    assert "hello comment" in j["comments"] and j["tail_hex"].startswith(b"FLAG{tail_stuff}".hex()), (j["comments"], j["tail_hex"])
    bad = tmp("jpg/not.jpg")
    open(bad, "wb").write(b"not a jpeg")
    code, _, _ = run("misc/jpg_exif.py", "--file", bad, "--json")
    assert code == 2


def test_misc_pdf_probe_flag_and_js():
    comp = zlib.compress(b"hello flag{pdf_ok} world")
    pdf = (b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Title (SecretDoc) /Author (axiuci) >>\nendobj\n"
           b"2 0 obj\n<< /Length " + str(len(comp)).encode() + b" /Filter /FlateDecode >>\nstream\n" + comp + b"\nendstream\nendobj\n"
           b"3 0 obj\n<< /S /JavaScript /JS (alert(1)) >>\nendobj\n%%EOF\n")
    p = tmp("pdf/secret.pdf")
    open(p, "wb").write(pdf)
    j = run_json("misc/pdf_probe.py", "--file", p)
    assert "flag{pdf_ok}" in j["flags"], j
    assert j["meta"].get("Title") == "SecretDoc" and j["meta"].get("Author") == "axiuci", j["meta"]
    assert j["interesting"].get("/JavaScript") == 1 and j["interesting"].get("/JS") == 1, j["interesting"]
    assert any(s["decoded_ok"] for s in j["streams"])


def test_misc_wav_lsb_info_and_extract():
    msg = b"flag{lsb}"
    samples = []
    for byte in msg:
        for k in range(7, -1, -1):
            samples.append(16000 + ((byte >> k) & 1))
    p = tmp("wav/lsb.wav")
    open(p, "wb").write(make_wav(samples))
    info = run_json("misc/wav_lsb.py", "--file", p, "--action", "info")
    assert info["fmt"]["bits"] == 16 and info["fmt"]["sample_rate"] == 8000 and info["data_size"] == len(samples) * 2, info
    ex = run_json("misc/wav_lsb.py", "--file", p, "--action", "extract", "--bits", "1", "--max-bytes", "32")
    assert "flag{lsb}" in ex["preview"] and "flag{lsb}" in ex["flags"], ex


def test_misc_stego_bits_and_plane():
    msg = b"OK!"
    data = bytearray()
    for byte in msg:
        for k in range(7, -1, -1):
            data.append((0xAA & 0xFE) | ((byte >> k) & 1))
    p = tmp("bits/secret.bin")
    open(p, "wb").write(bytes(data))
    j = run_json("misc/stego_bits.py", "--file", p, "--mode", "bits", "--bit", "0", "--max-bytes", "3")
    assert j["preview"] == "OK!" and j["hex_head"] == msg.hex(), j
    inv = run_json("misc/stego_bits.py", "--file", p, "--mode", "bits", "--bit", "0", "--invert", "--max-bytes", "3")
    assert inv["hex_head"] == bytes(b ^ 0xFF for b in msg).hex(), inv
    pl = run_json("misc/stego_bits.py", "--file", p, "--mode", "plane")
    assert len(pl["ratios_lsb_first"]) == 8 and 0 <= pl["ratios_lsb_first"][1] <= 1


def test_misc_morse_audio_decodes_sos():
    rate = 8000

    def tone(ms, on):
        return [10000 if on else 0] * int(rate * ms / 1000)

    samples = []
    for code, sym_ms in (("...", 40), ("---", 120), ("...", 40)):
        for _ in code:
            samples += tone(sym_ms, True)
            samples += tone(40, False)
        samples += tone(120, False)
    p = tmp("wav/morse.wav")
    open(p, "wb").write(make_wav(samples))
    j = run_json("misc/morse_audio.py", "--file", p)
    assert j["text"].replace(" ", "") == "SOS", j


def test_misc_new_scripts_help():
    for s in ("misc/jpg_exif.py", "misc/pdf_probe.py", "misc/wav_lsb.py", "misc/stego_bits.py", "misc/morse_audio.py"):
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