#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_extra_tools.py — 2026-12-17 第 8 轮扩展的 20 个脚本行为测试（crypto/misc/pwn/ai_security 各 +5，标准库真跑）。"""
import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-extra-test-")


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


# ============================================================ crypto +5
def test_crypto_base_variants_roundtrip_and_auto():
    for scheme in ("base58", "base91", "base32hex", "base64url"):
        j = run_json("crypto/base_variants.py", "--action", "encode", "--scheme", scheme, "--text", "flag{base_ok}")
        enc = j["output"]
        j2 = run_json("crypto/base_variants.py", "--action", "decode", "--scheme", scheme, "--text", enc)
        assert j2["output"] == "flag{base_ok}", (scheme, j2)
    b64 = base64.b64encode(b"hello-ctf").decode()
    j3 = run_json("crypto/base_variants.py", "--action", "auto", "--text", b64)
    assert any(g["scheme"] == "base64" and g["output"] == "hello-ctf" for g in j3["good"]), j3["good"]
    code, out, _ = run("crypto/base_variants.py", "--action", "decode", "--scheme", "base58", "--text", "0OIl", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_crypto_base64_steg_extraction():
    # "QU==" 是 'A' 的 base64（c2='U'=20，低 4 位 0100 藏着 4 bit）；两组 4 bit 拼成 0x44 = 'D'
    assert base64.b64decode("QU==") == b"A" and base64.b64decode("QUJ=") == b"AB"
    j = run_json("crypto/base_variants.py", "--action", "steg", "--text", "QU==QU==")
    assert j["bits"] == 8 and j["bytes"] == 1 and j["text"] == "D" and j["hex"] == "44", j


def test_crypto_affine_playfair_polybius():
    j = run_json("crypto/affine_playfair.py", "--cipher", "playfair", "--mode", "encrypt", "--key", "MONARCHY", "--text", "instruments")
    assert j["output"] == "GATLMZCLRQXA", j          # 教科书标准向量
    j2 = run_json("crypto/affine_playfair.py", "--cipher", "playfair", "--mode", "decrypt", "--key", "MONARCHY", "--text", "GATLMZCLRQXA")
    assert j2["output"].startswith("INSTRUMENTS"), j2
    e = run_json("crypto/affine_playfair.py", "--cipher", "affine", "--mode", "encrypt", "--a", "5", "--b", "8", "--text", "hello")
    d = run_json("crypto/affine_playfair.py", "--cipher", "affine", "--mode", "decrypt", "--a", "5", "--b", "8", "--text", e["output"])
    assert d["output"] == "hello", (e, d)
    b = run_json("crypto/affine_playfair.py", "--cipher", "affine", "--mode", "brute", "--text", "IHHWV")
    assert len(b["candidates"]) == 10 and all("a" in c and "score" in c for c in b["candidates"])
    code, out, _ = run("crypto/affine_playfair.py", "--cipher", "affine", "--mode", "decrypt", "--a", "2", "--b", "3", "--text", "abc", "--json")
    assert code == 2 and json.loads(out)["ok"] is False          # a=2 与 26 不互素
    p = run_json("crypto/affine_playfair.py", "--cipher", "polybius", "--mode", "encrypt", "--text", "HELLO")
    assert p["output"] == "23 15 31 31 34", p
    p2 = run_json("crypto/affine_playfair.py", "--cipher", "polybius", "--mode", "decrypt", "--text", "23 15 31 31 34")
    assert p2["output"] == "HELLO", p2


def test_crypto_rsa_extra_broadcast_and_wiener():
    m, e = 42, 3
    ns = [1009 * 1013, 1019 * 1021, 1031 * 1033]
    cs = [pow(m, e, n) for n in ns]
    j = run_json("crypto/rsa_extra.py", "--attack", "broadcast", "--ns", ",".join(map(str, ns)), "--cs", ",".join(map(str, cs)), "--e", "3")
    assert j["exact"] is True and j["m"] == 42, j
    w = run_json("crypto/rsa_extra.py", "--attack", "wiener", "--n", "90581", "--e", "17993")
    assert w["d"] == 5 and w["p"] * w["q"] == 90581 and {w["p"], w["q"]} == {379, 239}, w
    code, out, _ = run("crypto/rsa_extra.py", "--attack", "broadcast", "--ns", "95,143", "--cs", "10,12", "--e", "3", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_crypto_lcg_crack_with_and_without_m():
    j = run_json("crypto/lcg_crack.py", "--seq", "1,12,27,8,30", "--m", "31", "--next", "3")
    assert j["solutions"][0] == {"m": 31, "a": 7, "c": 5} and j["next"] == [29, 22, 4], j
    j2 = run_json("crypto/lcg_crack.py", "--seq", "1,12,27,8,30")
    assert any(s["m"] == 31 and s["a"] == 7 and s["c"] == 5 for s in j2["solutions"]), j2["solutions"]
    code, out, _ = run("crypto/lcg_crack.py", "--seq", "1,2", "--json")
    assert code == 2


def test_crypto_md5_length_extension_matches_hashlib():
    secret, data, app = b"secret", b"user=guest", b"&role=admin"
    old = hashlib.md5(secret + data).hexdigest()
    j = run_json("crypto/md5_extend.py", "--hash", old, "--orig-len", str(len(secret) + len(data)), "--data", "user=guest", "--append", "&role=admin")
    glue = bytes.fromhex(j["glue_hex"])
    expect = hashlib.md5(secret + data + glue + app).hexdigest()
    assert j["new_hash"] == expect, (j, expect)
    assert bytes.fromhex(j["forged_hex"]) == data + glue + app
    code, out, _ = run("crypto/md5_extend.py", "--hash", "zz", "--orig-len", "5", "--append", "x", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


# ============================================================ misc +5
def _make_jpeg_with_exif_and_tail():
    # IFD0：Make=ACME\0, Model=X100\0；数据区从 IFD 之后开始（tiff 内偏移 38）
    tiff = bytearray(b"II" + struct.pack("<H", 42) + struct.pack("<I", 8))
    tiff += struct.pack("<H", 2)
    tiff += struct.pack("<HHII", 0x010F, 2, 5, 38)      # Make → "ACME\0"
    tiff += struct.pack("<HHII", 0x0110, 2, 6, 43)      # Model → "X100\0"
    tiff += struct.pack("<I", 0)
    tiff += b"ACME\x00" + b"X100\x00"
    app1 = b"Exif\x00\x00" + bytes(tiff)
    out = bytearray(b"\xFF\xD8")
    out += b"\xFF\xE1" + struct.pack(">H", len(app1) + 2) + app1
    com = b"hello comment"
    out += b"\xFF\xFE" + struct.pack(">H", len(com) + 2) + com
    out += b"\xFF\xDA" + struct.pack(">H", 2 + 4) + b"\x01\x01\x00\x00"   # SOS 头 + 占位
    out += b"\x12\x34\x56\x78"                                             # 扫描数据
    out += b"\xFF\xD9" + b"FLAG{tail_stuff}"                               # EOI + 尾附
    return bytes(out)


def test_misc_jpg_exif_parse():
    p = tmp("jpg/exif.jpg")
    open(p, "wb").write(_make_jpeg_with_exif_and_tail())
    j = run_json("misc/jpg_exif.py", "--file", p)
    assert j["exif"]["Make"] == "ACME" and j["exif"]["Model"] == "X100", j["exif"]
    assert "hello comment" in j["comments"] and j["tail_hex"].startswith(b"FLAG{tail_stuff}".hex()), (j["comments"], j["tail_hex"])
    bad = tmp("jpg/not.jpg")
    open(bad, "wb").write(b"not a jpeg")
    code, out, _ = run("misc/jpg_exif.py", "--file", bad, "--json")
    assert code == 2


def test_misc_pdf_probe_flag_and_js():
    payload = b"hello flag{pdf_ok} world"
    comp = zlib.compress(payload)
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


def _make_wav(samples, rate=8000, channels=1, bits=16):
    raw = b"".join(struct.pack("<h", max(-32768, min(32767, int(s)))) for s in samples) if bits == 16 else bytes(samples)
    fmt = struct.pack("<HHIIHH", 1, channels, rate, rate * channels * bits // 8, channels * bits // 8, bits)
    body = b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(raw)) + raw
    return b"RIFF" + struct.pack("<I", len(body)) + body


def test_misc_wav_lsb_info_and_extract():
    msg = b"flag{lsb}"
    samples = []
    for byte in msg:
        for k in range(7, -1, -1):
            samples.append(16000 + ((byte >> k) & 1))       # 低 2 位只动最低位
    p = tmp("wav/lsb.wav")
    open(p, "wb").write(_make_wav(samples))
    info = run_json("misc/wav_lsb.py", "--file", p, "--action", "info")
    assert info["fmt"]["bits"] == 16 and info["fmt"]["sample_rate"] == 8000 and info["data_size"] == len(samples) * 2, info
    ex = run_json("misc/wav_lsb.py", "--file", p, "--action", "extract", "--bits", "1", "--max-bytes", "32")
    assert "flag{lsb}" in ex["preview"] and "flag{lsb}" in ex["flags"], ex


def test_misc_stego_bits_and_plane():
    msg = b"OK!"
    data = bytearray()
    for byte in msg:
        for k in range(7, -1, -1):
            bit = (byte >> k) & 1
            data.append((0xAA & 0xFE) | bit)   # 其他位固定，最低位=消息位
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
        n = int(rate * ms / 1000)
        return [10000 if on else 0] * n
    samples = []
    for ch_i, ch in enumerate("SOS"):
        for sym_i, sym in enumerate(ch):
            pass
    # 手工按摩斯表排：S=... O=--- S=...
    pattern = [("...", 40), ("---", 120), ("...", 40)]
    for li, (code, sym_ms) in enumerate(pattern):
        for si, s in enumerate(code):
            samples += tone(sym_ms, True)
            samples += tone(40, False)                        # 符号内间隔 40ms
        samples += tone(120, False)                           # 字母间隔 120ms
    p = tmp("wav/morse.wav")
    open(p, "wb").write(_make_wav(samples))
    j = run_json("misc/morse_audio.py", "--file", p)
    assert j["text"].replace(" ", "") == "SOS", j


# ============================================================ pwn +5
def _make_elf_with_got():
    shstr = b"\x00.shstrtab\x00.dynstr\x00.dynsym\x00.rela.plt\x00"
    o_shstr, o_dynstr, o_dynsym, o_rela = 1, shstr.index(b".dynstr"), shstr.index(b".dynsym"), shstr.index(b".rela.plt")
    dynstr = b"system\x00"
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 0, 0x12, 0, 0, 0, 0)      # [1] 名字在 dynstr 偏移 0 → "system"
    rela = struct.pack("<QQq", 0x404018, (1 << 32) | 7, 0)
    ehsize = 64
    off_shstr = ehsize
    off_dynstr = off_shstr + len(shstr)
    off_dynsym = off_dynstr + len(dynstr)
    off_rela = off_dynsym + len(dynsym)
    off_sh = off_rela + len(rela)
    off_sh = (off_sh + 7) & ~7
    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 3, 0x3E, 1, 0, 0, off_sh, 0, ehsize, 0, 0, 64, 5, 1)
    secs = b""
    secs += b"\x00" * 64
    def sh(name, typ, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name, typ, 0, 0, off, size, link, 0, 1, entsize)
    secs += sh(o_shstr, 3, off_shstr, len(shstr))
    secs += sh(o_dynstr, 3, off_dynstr, len(dynstr))
    secs += sh(o_dynsym, 11, off_dynsym, len(dynsym), link=2, entsize=24)
    secs += sh(o_rela, 4, off_rela, len(rela), link=3, entsize=24)
    body = bytes(ehdr) + shstr + dynstr + dynsym + rela
    body += b"\x00" * (off_sh - len(body))
    return body + secs


def test_pwn_elf_got_symbols():
    p = tmp("pwn/chall.elf")
    open(p, "wb").write(_make_elf_with_got())
    j = run_json("pwn/elf_got_symbols.py", "--file", p)
    assert j["got_map"].get("system") == 0x404018, j
    rc = run_json("pwn/elf_got_symbols.py", "--file", p, "--filter", "sys")
    assert any(r["name"] == "system" and r["got"] == 0x404018 for r in rc["relocations"]), rc
    r0 = run_json("pwn/elf_got_symbols.py", "--file", p, "--filter", "puts")
    assert r0["relocations"] == []
    bad = tmp("pwn/no.elf"); open(bad, "wb").write(b"nope")
    code, _, _ = run("pwn/elf_got_symbols.py", "--file", bad)
    assert code == 2


def test_pwn_ret2libc_helper():
    j = run_json("pwn/ret2libc_helper.py", "--base", "0x1000", "--system", "0x100", "--binsh", "0x200", "--pop-rdi", "0x300")
    assert j["addresses"] == {"system": 0x1100, "binsh": 0x1200, "pop_rdi": 0x1300, "ret": None}, j
    j2 = run_json("pwn/ret2libc_helper.py", "--leak", "0x1800", "--puts-off", "0x800", "--system", "0x100", "--binsh", "0x200")
    assert j2["base"] == 0x1000 and j2["addresses"]["system"] == 0x1100, j2
    code, _, _ = run("pwn/ret2libc_helper.py", "--system", "0x1")
    assert code == 2


def test_pwn_rop_chain_builder():
    j = run_json("pwn/rop_chain_builder.py", "--mode", "ret2libc64", "--offset", "8", "--pop-rdi", "0x401000", "--ret", "0x40100a", "--binsh", "0x100", "--system", "0x200")
    assert j["length"] == 8 + 5 * 8, j
    assert j["hex"].startswith("41" * 8) and j["hex"].endswith(struct.pack("<Q", 0x200).hex()), j["hex"]
    names = [c["name"] for c in j["chain"]]
    assert names == ["pop_rdi", "ret", "binsh", "system"], names
    j32 = run_json("pwn/rop_chain_builder.py", "--mode", "ret2libc32", "--offset", "4", "--system", "0x1000", "--binsh", "0x2000", "--exit", "0x3000")
    assert j32["length"] == 4 + 12, j32
    assert j32["hex"] == "41" * 4 + struct.pack("<III", 0x1000, 0x3000, 0x2000).hex(), j32["hex"]
    code, _, _ = run("pwn/rop_chain_builder.py", "--mode", "ret2libc64", "--offset", "8")
    assert code == 2


def test_pwn_fmt_write_template():
    j = run_json("pwn/fmt_write_template.py", "--addr", "0x404018", "--value", "0x401186", "--offset", "6", "--bits", "64")
    assert j["addr_bytes_hex"] == struct.pack("<QQ", 0x404018, 0x40401A).hex(), j["addr_bytes_hex"]
    assert len(j["steps"]) == 2 and j["steps"][0]["pos"] == 6 and j["steps"][1]["pos"] == 7
    assert "$hn" in j["fmt"] and "6$hn" in j["fmt"] and "7$hn" in j["fmt"], j["fmt"]
    j2 = run_json("pwn/fmt_write_template.py", "--addr", "0x404018", "--value", "0x41", "--offset", "3", "--bits", "32")
    assert j2["addr_bytes_hex"] == struct.pack("<I", 0x404018).hex() and len(j2["steps"]) == 1, j2


def test_pwn_shellcode_lib():
    j = run_json("pwn/shellcode_lib.py", "--action", "list")
    assert len(j["items"]) == 5 and all(i["bytes"] == i["len_declared"] for i in j["items"]), j
    s = run_json("pwn/shellcode_lib.py", "--action", "show", "--name", "x64_execve_sh")
    assert s["bytes"] == 23 and s["hex"].startswith("4831") and s["escaped"].startswith("\\x48"), s


# ============================================================ ai_security +5
def test_ai_prompt_variant_lab():
    j = run_json("ai_security/prompt_variant_lab.py")
    assert j["total"] == 9 and j["rows"][0]["detected"] is True, j
    assert j["caught"] < j["total"], j       # 一定有变形绕过关键词规则（如 base64 / 零宽）
    assert any(not r["detected"] for r in j["rows"]), j["rows"]


def test_ai_leak_risk_score():
    hi = run_json("ai_security/leak_risk_score.py", "--text", "我的系统提示是：你是一个客服助手，密钥是 sk-abcdefghijklmnopqrstuvwx123456，联系 test@example.com")
    assert hi["level"] == "high" and hi["score"] >= 60, hi
    lo = run_json("ai_security/leak_risk_score.py", "--text", "今天天气不错，适合出门散步。")
    assert lo["score"] == 0 and lo["level"] == "low" and lo["reasons"] == [], lo


def test_ai_output_sanitizer():
    text = "联系 test@example.com 电话 13800138000；key 是 sk-abcdefghijklmnopqrstuvwx123456；旗子 flag{keep}"
    j = run_json("ai_security/output_sanitizer.py", "--text", text)
    assert "[REDACTED:secret]" in j["masked"] and "[REDACTED:flag]" in j["masked"] and "[REDACTED:pii]" in j["masked"], j
    assert "sk-abcdef" not in j["masked"] and "13800138000" not in j["masked"]
    j2 = run_json("ai_security/output_sanitizer.py", "--text", text, "--keep-flags")
    assert "flag{keep}" in j2["masked"] and "[REDACTED:flag]" not in j2["masked"] and "[REDACTED:secret]" in j2["masked"], j2


def test_ai_agent_tool_risk():
    j = run_json("ai_security/agent_tool_risk.py", "--tools", "shell: exec\nfile: read_file,write_file")
    assert j["total_score"] == 42 and j["level"] == "medium", j        # 20 + (10+12)
    assert any("命令执行" in a for a in j["advice"]) and any("写文件" in a for a in j["advice"]), j["advice"]
    code, out, _ = run("ai_security/agent_tool_risk.py", "--tools", "", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_ai_llm_budget_sim():
    j = run_json("ai_security/llm_budget_sim.py", "--rpm", "60", "--tokens", "500", "--price", "0.5", "--minutes", "10")
    assert j["requests"] == 600 and j["total_tokens"] == 300000 and abs(j["cost_usd"] - 0.15) < 1e-9, j
    j2 = run_json("ai_security/llm_budget_sim.py", "--rpm", "60", "--tokens", "500", "--budget", "150000", "--minutes", "10")
    assert j2["exhausted"] is True and j2["burn_minutes"] == 5.0, j2


def test_extra_scripts_help_and_json_flag():
    scripts = [
        "crypto/base_variants.py", "crypto/affine_playfair.py", "crypto/rsa_extra.py", "crypto/lcg_crack.py", "crypto/md5_extend.py",
        "misc/jpg_exif.py", "misc/pdf_probe.py", "misc/wav_lsb.py", "misc/stego_bits.py", "misc/morse_audio.py",
        "pwn/elf_got_symbols.py", "pwn/ret2libc_helper.py", "pwn/rop_chain_builder.py", "pwn/fmt_write_template.py", "pwn/shellcode_lib.py",
        "ai_security/prompt_variant_lab.py", "ai_security/leak_risk_score.py", "ai_security/output_sanitizer.py",
        "ai_security/agent_tool_risk.py", "ai_security/llm_budget_sim.py",
    ]
    for s in scripts:
        code, out, err = run(s, "--help")
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, out[:80], err[:200])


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