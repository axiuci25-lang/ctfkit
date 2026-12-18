#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_misc_tools.py — Misc 首批 5 个原创脚本的行为测试（只用标准库，subprocess 真跑脚本 + 现场造样本文件）。

运行：
    python tests/test_misc_tools.py
    python tests/test_misc_tools.py -v
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MISC = os.path.join(ROOT, "scripts", "misc")
TMP = tempfile.mkdtemp(prefix="ctfkit-misc-test-")


def run(script, *args):
    p = subprocess.run([sys.executable, os.path.join(MISC, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args):
    code, out, err = run(script, *args, "--json")
    assert code == 0, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def tmp_path(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


# ---------------------------------------------------------------- 造 PNG 样本
def _chunk(typ: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + typ + data + struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF)


def make_png(path, width, height, channels=3, pixels=None, text=None):
    """channels=3 → colortype 2 (RGB)；channels=4 → colortype 6 (RGBA)。filter 全用 0。"""
    colortype = 2 if channels == 3 else 6
    ihdr = struct.pack(">IIBBBBB", width, height, 8, colortype, 0, 0, 0)
    raw = bytearray()
    stride = width * channels
    for y in range(height):
        raw.append(0)
        raw += pixels[y * stride:(y + 1) * stride]
    out = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr)
    if text is not None:
        out += _chunk(b"tEXt", b"Comment\x00" + text.encode("latin1"))
    out += _chunk(b"IDAT", zlib.compress(bytes(raw))) + _chunk(b"IEND", b"")
    open(path, "wb").write(out)


# ---------------------------------------------------------------- file_magic
def test_file_magic_png_disguised_as_jpg():
    d = os.path.join(TMP, "magic")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "flag.jpg")
    make_png(p, 2, 2, 3, bytes([255, 0, 0] * 4))
    j = run_json("file_magic.py", "--file", p)
    assert "PNG" in j["primary"] and j["mismatch"] is True, j
    code, out, _ = run("file_magic.py", "--file", p)
    assert code == 0 and "不一致" in out and "PNG" in out, out


def test_file_magic_zip_pdf_text_and_missing():
    d = os.path.join(TMP, "magic")
    os.makedirs(d, exist_ok=True)
    zp = os.path.join(d, "a.zip")
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("a.txt", "hi")
    j = run_json("file_magic.py", "--file", zp)
    assert "ZIP" in j["primary"] and j["mismatch"] is False, j
    pp = os.path.join(d, "doc.bin")
    open(pp, "wb").write(b"%PDF-1.7\n...")
    assert "PDF" in run_json("file_magic.py", "--file", pp)["primary"]
    tp = os.path.join(d, "note.md")
    open(tp, "w", encoding="utf-8").write("hello plain text\n")
    assert "纯文本" in run_json("file_magic.py", "--file", tp)["primary"]
    code, _, err = run("file_magic.py", "--file", os.path.join(d, "nope.bin"))
    assert code == 2, (code, err)


# ---------------------------------------------------------------- png_chunk
def test_png_chunk_list_and_text_chunk():
    p = tmp_path("png/with_text.png")
    make_png(p, 4, 4, 3, bytes([10, 20, 30] * 16), text="flag{png_text_chunk}")
    j = run_json("png_chunk.py", "--file", p)
    types = [c["type"] for c in j["chunks"]]
    assert types[0] == "IHDR" and "IDAT" in types and types[-1] == "IEND", types
    assert all(c["crc_ok"] for c in j["chunks"])
    assert j["ihdr"]["width"] == 4 and j["ihdr"]["height"] == 4 and j["ihdr"]["colortype"] == 2
    assert any(t["key"] == "Comment" and "flag{png_text_chunk}" in t["text"] for t in j["texts"]), j["texts"]
    code, out, _ = run("png_chunk.py", "--file", p)
    assert code == 0 and "flag{png_text_chunk}" in out and "CRC✓" in out, out


def test_png_chunk_lsb_extract_flag():
    msg = b"flag{lsb_ok}"
    bits = []
    for byte in msg:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    w, h = 8, 6  # 48 像素 * 3 = 144 bit ≥ 104 bit
    need = w * h * 3
    bits += [0] * (need - len(bits))
    pixels = bytearray()
    for i in range(w * h):
        pixels += bytes([0x80 | bits[i * 3], 0x80 | bits[i * 3 + 1], 0x80 | bits[i * 3 + 2]])
    p = tmp_path("png/lsb.png")
    make_png(p, w, h, 3, bytes(pixels))
    j = run_json("png_chunk.py", "--file", p, "--lsb")
    assert j["lsb"] is not None and j["lsb"]["flag"] == "flag{lsb_ok}", j.get("lsb")
    code, out, _ = run("png_chunk.py", "--file", p, "--lsb")
    assert code == 0 and "flag{lsb_ok}" in out, out


def test_png_chunk_rejects_non_png():
    p = tmp_path("png/notpng.png")
    open(p, "wb").write(b"not a png file at all")
    code, out, err = run("png_chunk.py", "--file", p)
    assert code == 2 and "不是 PNG" in (out + err), (code, out, err)


# ---------------------------------------------------------------- zip_probe
def test_zip_probe_normal_zip():
    p = tmp_path("zip/normal.zip")
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("hello.txt", "hello zip")
        z.writestr("flag.txt", "flag{zip_ok}")
    j = run_json("zip_probe.py", "--file", p)
    assert len(j["entries"]) == 2 and all(e["status"] == "ok" for e in j["entries"]), j["entries"]
    assert not j["pseudo_encrypted"] and not j["bad_crc"] and not j["encrypted"]
    code, out, _ = run("zip_probe.py", "--file", p)
    assert code == 0 and "常规 ZIP" in out, out


def test_zip_probe_pseudo_encrypted():
    p = tmp_path("zip/pseudo.zip")
    with zipfile.ZipFile(p, "w", zipfile.ZIP_STORED) as z:
        z.writestr("secret.txt", "flag{pseudo_zip}")
    data = bytearray(open(p, "rb").read())
    # 本地文件头：PK\x03\x04 | ver(2) | flag(2) → 偏移 6
    assert data[:4] == b"PK\x03\x04"
    flag = struct.unpack("<H", bytes(data[6:8]))[0]
    data[6:8] = struct.pack("<H", flag | 1)
    open(p, "wb").write(bytes(data))
    j = run_json("zip_probe.py", "--file", p)
    assert j["pseudo_encrypted"] == ["secret.txt"], j
    code, out, _ = run("zip_probe.py", "--file", p)
    assert code == 0 and "伪加密" in out, out


def test_zip_probe_bad_crc_detected():
    p = tmp_path("zip/badcrc.zip")
    with zipfile.ZipFile(p, "w", zipfile.ZIP_STORED) as z:
        z.writestr("data.bin", "HELLO_WORLD_123")
    data = bytearray(open(p, "rb").read())
    i = data.find(b"HELLO_WORLD_123")
    assert i > 0
    data[i] = ord("h")  # 改内容不改 CRC
    open(p, "wb").write(bytes(data))
    j = run_json("zip_probe.py", "--file", p)
    assert j["bad_crc"] == ["data.bin"], j["entries"]
    assert j["entries"][0]["status"] == "bad-crc"


# ---------------------------------------------------------------- pcap_prefilter
def _eth_ipv4_tcp(payload: bytes) -> bytes:
    eth = b"\x00" * 12 + struct.pack(">H", 0x0800)
    ip = bytes([0x45, 0x00]) + struct.pack(">H", 20 + 20 + len(payload)) + b"\x00\x00\x00\x00" + bytes([64, 6]) + b"\x00\x00" + b"\x0a\x00\x00\x01\x0a\x00\x00\x02"
    tcp = struct.pack(">HHIIBBHHH", 12345, 80, 0, 0, 0x50, 0x18, 8192, 0, 0)
    return eth + ip + tcp + payload


def make_pcap(path, payloads):
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, pl in enumerate(payloads):
        pkt = _eth_ipv4_tcp(pl)
        out += struct.pack("<IIII", 1700000000 + i, 0, len(pkt), len(pkt)) + pkt
    open(path, "wb").write(bytes(out))


def test_pcap_prefilter_stats_and_filter():
    p = tmp_path("pcap/test.pcap")
    make_pcap(p, [b"GET / HTTP/1.1\r\nHost: a\r\n\r\nflag{pcap_ok}", b"hello world", b"another packet"])
    j = run_json("pcap_prefilter.py", "--file", p)
    assert j["packets"] == 3 and j["protocols"].get("TCP") == 3, j
    j2 = run_json("pcap_prefilter.py", "--file", p, "--filter", "flag")
    assert len(j2["matched"]) == 1 and "flag{pcap_ok}" in j2["matched"][0]["context"], j2["matched"]
    assert j2["matched"][0]["proto"] == "TCP" and j2["matched"][0]["index"] == 1
    code, out, _ = run("pcap_prefilter.py", "--file", p, "--filter", "nothing-here-xyz")
    assert code == 0 and "没命中" in out, out


def test_pcap_prefilter_rejects_garbage():
    p = tmp_path("pcap/bad.pcap")
    open(p, "wb").write(b"not a pcap")
    code, out, err = run("pcap_prefilter.py", "--file", p)
    assert code == 2 and "不认识" in (out + err), (code, out, err)


# ---------------------------------------------------------------- strings_entropy
def test_strings_entropy_low_and_wide_strings():
    p = tmp_path("se/text.bin")
    body = b"hello world " + "flag{strings_ok}".encode() + b" tail " + "WIDE_SECRET".encode("utf-16-le") + b"\x00\x00"
    open(p, "wb").write(body)
    j = run_json("strings_entropy.py", "--file", p, "--min-len", "4")
    assert j["flags"] == ["flag{strings_ok}"], j["flags"]
    assert any(s["kind"] == "utf16le" and "WIDE_SECRET" in s["text"] for s in j["strings"]), j["strings"]
    assert j["entropy"] < 5.5 and "低熵" in j["verdict"] or "中等" in j["verdict"], j["verdict"]
    code, out, _ = run("strings_entropy.py", "--file", p)
    assert code == 0 and "flag{strings_ok}" in out and "★ flag 特征" in out, out


def test_strings_entropy_high_entropy_detected():
    p = tmp_path("se/rand.bin")
    open(p, "wb").write(bytes(range(256)) * 8)  # 均匀分布 256 种字节 → 熵 = 8.0
    j = run_json("strings_entropy.py", "--file", p)
    assert abs(j["entropy"] - 8.0) < 0.01 and "高熵" in j["verdict"], (j["entropy"], j["verdict"])
    assert j["top_blocks"] and all(abs(b["entropy"] - 8.0) < 0.01 for b in j["top_blocks"])


def test_all_misc_scripts_help_and_json_flag():
    for s in ("file_magic.py", "png_chunk.py", "zip_probe.py", "pcap_prefilter.py", "strings_entropy.py"):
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