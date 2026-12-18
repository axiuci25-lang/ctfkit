#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r20_misc_tools.py — 第 20 轮 misc 扩到 16（4 子类×4）：bmp_lsb / gif_info / mp3_id3 / brainfuck / morse_text / pyjail_hints 行为测试。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r20-misc-")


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


def make_bmp_24(width, height_topdown, pixel_rows):
    """pixel_rows: 每行 bytes（长度 width*3，BGR），自上而下；写入时 height 为负（top-down 方便测试）。"""
    stride = ((width * 3 + 31) // 32) * 4
    rows = b"".join(r + b"\x00" * (stride - len(r)) for r in pixel_rows)
    off = 54
    hdr = b"BM" + struct.pack("<IHHI", off + len(rows), 0, 0, off)
    dib = struct.pack("<IiiHHIIiiII", 40, width, -height_topdown if height_topdown else 0, 1, 24, 0, len(rows), 2835, 2835, 0, 0)
    return hdr + dib + rows


def test_bmp_lsb():
    msg = b"Hi!"
    bits = "".join(format(b, "08b") for b in msg)  # 24 bits
    width, height = 8, 3  # 24 像素
    rows = []
    k = 0
    for r in range(height):
        row = bytearray()
        for x in range(width):
            b = int(bits[k]) if k < len(bits) else 0
            k += 1
            row += bytes([b, 0x55, 0xAA])  # B 通道放隐藏位，G/R 用固定值干扰
        rows.append(bytes(row))
    p = write("lsb.bmp", make_bmp_24(width, height, rows))
    j = run_json("misc/bmp_lsb.py", "--file", p, "--channel", "b", "--max-bytes", "3")
    assert j["ok"] and j["width"] == 8 and j["height"] == 3 and j["bpp"] == 24, j
    assert bytes.fromhex(j["hex"]) == msg and j["text"] == "Hi!", j
    # all 通道：B(隐藏位) + G(0x55 的 LSB=1) + R(0xAA 的 LSB=0) 依次取位 → 与单 B 通道不同
    j2 = run_json("misc/bmp_lsb.py", "--file", p, "--channel", "all", "--max-bytes", "8")
    assert j2["channel"] == "all" and j2["length"] == 8 and bytes.fromhex(j2["hex"]) != msg, j2
    # 不存在的通道 a（24bpp 没有 alpha）
    code, out, _ = run("misc/bmp_lsb.py", "--file", p, "--channel", "a")
    assert code == 1 and "通道 a 不存在" in json.loads(out)["error"], out
    # 非 BMP
    code2, out2, _ = run("misc/bmp_lsb.py", "--file", write("x.bmp", b"not a bmp"))
    assert code2 == 1 and json.loads(out2)["ok"] is False, out2


def test_gif_info():
    # 手工拼一个 GIF89a：3x2 画布，无全局调色板；GCE(delay=10) + 1 帧 + 注释 + NETSCAPE 循环 5
    gif = bytearray(b"GIF89a")
    gif += struct.pack("<HHBBB", 3, 2, 0x00, 0, 0)
    gif += bytes([0x21, 0xF9, 0x04, 0x04, 0x0A, 0x00, 0x00, 0x00])  # GCE: delay 10 (1/100s)
    gif += bytes([0x2C]) + struct.pack("<HHHHB", 0, 0, 3, 2, 0x00) + bytes([0x02, 0x02, 0x4C, 0x01, 0x00])
    cmt = b"flag{gif_comment}"
    gif += bytes([0x21, 0xFE, len(cmt)]) + cmt + b"\x00"
    gif += bytes([0x21, 0xFF, 0x0B]) + b"NETSCAPE2.0" + bytes([0x03, 0x01, 0x05, 0x00, 0x00])
    gif += bytes([0x3B])
    p = write("chal.gif", bytes(gif))
    j = run_json("misc/gif_info.py", "--file", p)
    assert j["ok"] and j["version"] == "GIF89a" and (j["width"], j["height"]) == (3, 2), j
    assert j["frames"] == 1 and j["comments"] == ["flag{gif_comment}"] and j["loop"] == 5, j
    assert j["frame_delays_cs"] == [10] and j["transparent_frames"] == 0 and j["has_global_palette"] is False, j
    code, out, _ = run("misc/gif_info.py", "--file", write("bad.gif", b"PNG..." + b"\x00" * 20))
    assert code == 1 and "不是 GIF" in json.loads(out)["error"], out


def _id3_text_frame(fid: str, text: str, ver=3):
    raw = b"\x03" + text.encode("utf-8") + b"\x00"
    if ver == 4:
        n = len(raw)
        size = bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])
    else:
        size = struct.pack(">I", len(raw))
    return fid.encode() + size + b"\x00\x00" + raw


def test_mp3_id3():
    frames = _id3_text_frame("TIT2", "flag{mp3_title}") + _id3_text_frame("TPE1", "axiuci") + _id3_text_frame("TALB", "ctf")
    n = len(frames)
    ss = bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])
    v2 = b"ID3" + bytes([3, 0, 0]) + ss + frames + b"\x00" * 16
    audio = b"\xFF\xFB\x90\x00" + b"\x00" * 20
    v1 = b"TAG" + b"V1Title".ljust(30, b"\x00") + b"V1Artist".ljust(30, b"\x00") + b"V1Album".ljust(30, b"\x00") + b"2026" + b"comm".ljust(30, b"\x00") + b"\xFF"
    p = write("song.mp3", v2 + audio + v1)
    j = run_json("misc/mp3_id3.py", "--file", p)
    assert j["ok"] and j["id3v2"]["version"] == "2.3", j
    fr = {f["id"]: f for f in j["id3v2"]["frames"]}
    assert fr["TIT2"]["text"] == "flag{mp3_title}" and fr["TIT2"]["field"] == "title", fr
    assert fr["TPE1"]["text"] == "axiuci" and fr["TALB"]["text"] == "ctf", fr
    assert j["id3v1"]["title"] == "V1Title" and j["id3v1"]["artist"] == "V1Artist" and j["id3v1"]["year"] == "2026", j["id3v1"]
    assert j["first_frame_offset"] == len(v2), (j["first_frame_offset"], len(v2))
    # 只有 ID3v1 的纯标签文件
    j2 = run_json("misc/mp3_id3.py", "--file", write("onlyv1.mp3", v1))
    assert j2["id3v2"] is None and j2["id3v1"]["title"] == "V1Title" and j2["first_frame_offset"] is None, j2
    code, out, _ = run("misc/mp3_id3.py", "--file", write("none.mp3", b"\x00" * 200))
    assert code == 1 and json.loads(out)["ok"] is False, out


def test_brainfuck():
    j = run_json("misc/brainfuck.py", "--code", "++++++++[>++++++++<-]>+.")
    assert j["ok"] and j["output"] == "A" and j["truncated"] is False and j["steps"] > 0, j
    j2 = run_json("misc/brainfuck.py", "--code", ",[.,]", "--input", "hi")
    assert j2["output"] == "hi", j2
    j3 = run_json("misc/brainfuck.py", "--code", "+[]", "--max-steps", "200")
    assert j3["truncated"] is True and j3["steps"] == 200, j3
    # 括号不匹配
    code, out, _ = run("misc/brainfuck.py", "--code", "[[]")
    assert code == 1 and "括号" in json.loads(out)["error"], out
    # 忽略非指令字符（注释）
    j4 = run_json("misc/brainfuck.py", "--code", "hello ++++++++[>++++++++<-]>+. world")
    assert j4["output"] == "A", j4


def test_morse_text():
    j = run_json("misc/morse_text.py", "--text", "SOS HI")
    assert j["ok"] and j["mode"] == "encode" and j["result"] == "... --- ... / .... ..", j
    j2 = run_json("misc/morse_text.py", "--text", "... --- ... / .... ..")
    assert j2["mode"] == "decode" and j2["result"] == "SOS HI" and j2["unknown"] == [], j2
    # auto：纯点划多 token（有空格）→ decode
    j3 = run_json("misc/morse_text.py", "--text", "... ---")
    assert j3["mode"] == "decode" and j3["result"] == "SO", j3
    # 单 token 纯点划有歧义（.... 既像四个点又像 H）→ 按文本当 encode
    j3b = run_json("misc/morse_text.py", "--text", "....")
    assert j3b["mode"] == "encode", j3b
    # 未知码字收集
    j4 = run_json("misc/morse_text.py", "--text", ".- ........", "--mode", "decode")
    assert j4["result"] == "A?" and j4["unknown"] == ["........"], j4
    # 数字 + 标点往返
    j5 = run_json("misc/morse_text.py", "--text", "CTF 2026!")
    assert j5["result"] == "-.-. - ..-. / ..--- ----- ..--- -.... -.-.--", j5["result"]
    back = run_json("misc/morse_text.py", "--text", j5["result"])
    assert back["result"] == "CTF 2026!", back


def test_pyjail_hints():
    j = run_json("misc/pyjail_hints.py", "--keyword", "subprocess", "--banned", "import,open")
    assert j["ok"] and j["count"] >= 3, j
    usable = {e["id"] for e in j["entries"] if e["usable"]}
    blocked = {e["id"] for e in j["entries"] if not e["usable"]}
    assert "os_system" in blocked and "import" in next(e["blocked_by"] for e in j["entries"] if e["id"] == "os_system"), j
    assert "subclasses" in usable, j["entries"]  # 这条不含 import/open
    jl = run_json("misc/pyjail_hints.py", "--list")
    assert jl["count"] == jl["total"] >= 10 and all("usable" in e for e in jl["entries"]), jl
    jn = run_json("misc/pyjail_hints.py", "--keyword", "zzz_no_such_tag")
    assert jn["count"] == 0 and jn["ok"], jn


def test_r20_misc_help():
    for s in ("bmp_lsb", "gif_info", "mp3_id3", "brainfuck", "morse_text", "pyjail_hints"):
        code, out, err = run("misc/%s.py" % s, "--help", with_json=False)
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