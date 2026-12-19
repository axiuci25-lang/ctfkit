#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r35_pwn_tools.py — 第 35 轮（v1.6.0）：Pwn 16→20（每子类 +1，4 个原创脚本）行为测试。"""
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
MANIFEST = os.path.join(SCRIPTS, "manifest.json")
TMP = tempfile.mkdtemp(prefix="ctfkit-r35-")


def wf(name, content):
    p = os.path.join(TMP, name)
    if isinstance(content, bytes):
        open(p, "wb").write(content)
    else:
        open(p, "w", encoding="utf-8").write(content)
    return p


def run(rel, *args, with_json=True, timeout=30):
    cmd = [sys.executable, os.path.join(SCRIPTS, rel)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def rj(rel, *args, expect=0):
    code, out, err = run(rel, *args)
    assert code == expect, (rel, args, code, out[-300:], err[-300:])
    if not out.strip():
        return {"ok": False, "rc": code}
    return json.loads(out)


def test_manifest_pwn_expansion():
    m = json.load(open(MANIFEST, encoding="utf-8"))
    ts = m["tools"]
    assert len(ts) == 331 and m["app"]["version"] == "1.11.0"
    pwn = [t for t in ts if t["category"] == "pwn"]
    assert len(pwn) == 20, len(pwn)
    groups = [t["group"] for t in pwn]
    assert groups == sum(([g] * 5 for g in ["80_pwn_triage", "81_pwn_stack", "82_pwn_advanced", "83_pwn_fmt_shellcode"]), []), groups
    byid = {t["id"]: t for t in pwn}
    expect = {"pwn_libc_id": "80_pwn_triage", "pwn_rop_planner": "81_pwn_stack",
              "pwn_got_plan": "82_pwn_advanced", "pwn_stack_pivot_calc": "83_pwn_fmt_shellcode"}
    for tid, g in expect.items():
        t = byid[tid]
        assert t["group"] == g and t["status"] == "ready" and t["network"] is False
        assert "第 35 轮" in t["changes"], t["changes"]
        assert os.path.isfile(os.path.join(SCRIPTS, t["entry"])), t["entry"]


def test_libc_id():
    j = rj("pwn/libc_id.py", "--last12", "0x870")
    assert j["ok"] and j["last12"] == "0x870" and j["verdict"] == "matched"
    assert any("2.31" in c["name"] for c in j["candidates"])
    assert 0 <= j["candidates"][0]["puts"] <= 0xFFF
    # 符号过滤
    jf = rj("pwn/libc_id.py", "--last12", "0x522", "--symbol", "system")
    assert all(c["system"] == 0x522 for c in jf["candidates"]), jf
    # 不命中
    jn = rj("pwn/libc_id.py", "--last12", "0x001")
    assert jn["candidate_count"] == 0 and jn["verdict"] == "unknown"
    # leak + 偏移反推
    jl = rj("pwn/libc_id.py", "--leak", "0x7f1234500870", "--symbol", "0x870")
    assert jl["ok"] and jl["last12"] == "0x000", jl
    # 错误
    assert rj("pwn/libc_id.py", expect=2)["ok"] is False
    assert rj("pwn/libc_id.py", "--last12", "zz", expect=2)["ok"] is False


def test_rop_planner():
    gad = "\n".join([
        "0x401234: pop rdi; ret",
        "0x401238: pop rsi; pop r15; ret",
        "0x401240: pop rdx; ret",
        "0x401250: syscall",
        "0x401260: ret",
    ])
    j = rj("pwn/rop_planner.py", "--text", gad, "--mode", "system")
    assert j["ok"] and j["verdict"] == "plannable" and j["missing"] == []
    assert [c["gadget"] for c in j["chain"]][:2] == ["pop rdi", "ret"], j["chain"]
    assert j["payload_bytes_excl_padding"] == 5 * 8 and j["parsed"] == 5
    je = rj("pwn/rop_planner.py", "--text", gad, "--mode", "execve")
    assert je["verdict"] == "plannable" and "syscall" in [c["gadget"] for c in je["chain"]]
    # 缺 gadget
    jm = rj("pwn/rop_planner.py", "--text", "0x401234: pop rdi; ret\n0x401260: ret", "--mode", "execve")
    assert jm["verdict"] == "missing_gadgets" and set(jm["missing"]) == {"pop rsi", "pop rdx", "syscall"}
    assert any("ret2csu" in t for t in jm["tips"]), jm["tips"]
    # 文件输入 + 注释/空行
    p = wf("g.txt", "# my gadgets\n\n0x401234: pop rdi; ret\n0x401260: ret\n")
    jf = rj("pwn/rop_planner.py", "--gadgets", p, "--mode", "system")
    assert jf["verdict"] == "plannable" and jf["parsed"] == 2
    # no-binsh 提示不影响链但 needs 增加
    jn = rj("pwn/rop_planner.py", "--text", gad, "--mode", "system", "--no-binsh")
    assert jn["ok"]
    # 错误
    assert rj("pwn/rop_planner.py", expect=2)["ok"] is False
    assert rj("pwn/rop_planner.py", "--text", "# only comments", expect=2)["ok"] is False
    assert rj("pwn/rop_planner.py", "--text", gad, "--gadgets", p, expect=2)["ok"] is False


def _fake_elf64():
    """构造最小 ELF64：节头 .shstrtab/.got.plt/.dynsym/.dynstr/.rela.plt（无真实代码），用于 got_plan 正路径。"""
    shstr = b"\x00.shstrtab\x00.got.plt\x00.dynsym\x00.dynstr\x00.rela.plt\x00"
    i_shstr = shstr.index(b".shstrtab")
    i_got = shstr.index(b".got.plt")
    i_dynsym = shstr.index(b".dynsym")
    i_dynstr = shstr.index(b".dynstr")
    i_rela = shstr.index(b".rela.plt")

    dynstr = b"\x00printf\x00"
    # dynsym: index 0 = null symbol，index 1 = printf（name_off, info(bind<<4|type), other, shndx, value, size）
    dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 0, 0, 0)
    # rela entry: r_offset=0x404018(GOT), r_info=(sym_idx=1)<<32 | 7(R_X86_64_JUMP_SLOT), addend
    rela = struct.pack("<QQq", 0x404018, (1 << 32) | 7, 0)

    ehsize = 64
    body = bytearray()
    off = ehsize
    # .dynstr
    off_dynstr = off; body += dynstr; off += len(dynstr)
    # .dynsym
    off_dynsym = off; body += dynsym; off += len(dynsym)
    # .rela.plt
    off_rela = off; body += rela; off += len(rela)
    # .got.plt
    off_got = off; body += b"\x00" * 32; off += 32
    # .shstrtab
    off_shstr = off; body += shstr; off += len(shstr)
    # 对齐到 8（节头）
    while off % 8:
        body += b"\x00"; off += 1
    shoff = off

    def sh(name_off, stype, flags, addr, offset, size, link, info, align, entsize):
        return struct.pack("<IIQQQQIIQQ", name_off, stype, flags, addr, offset, size, link, info, align, entsize)

    # 索引：0=NULL, 1=.dynstr, 2=.dynsym, 3=.rela.plt, 4=.got.plt, 5=.shstrtab
    secs = [
        sh(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        sh(i_dynstr, 3, 2, 0, off_dynstr, len(dynstr), 0, 0, 1, 0),
        sh(i_dynsym, 11, 2, 0, off_dynsym, len(dynsym), 1, 1, 8, 24),
        sh(i_rela, 4, 2, 0, off_rela, len(rela), 2, 0, 8, 24),
        sh(i_got, 1, 3, 0x404000, off_got, 32, 0, 0, 8, 8),
        sh(i_shstr, 3, 0, 0, off_shstr, len(shstr), 0, 0, 1, 0),
    ]
    sht = b"".join(secs)
    body += sht
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    hdr = ident + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, shoff, 0, ehsize, 0, 0, 64, 6, 5)
    return bytes(hdr) + bytes(body)


def test_got_plan():
    elf = _fake_elf64()
    p = wf("fake.elf", elf)
    j = rj("pwn/got_plan.py", "--file", p, "--symbol", "printf")
    assert j["ok"] and j["bits"] == 64 and j["symbol"] == "printf", j
    assert j["got_slot"] == "0x404018" and j["reloc_type"] == 7, j
    assert j["verdict"] == "info_only" and "bytes_to_overwrite" not in j
    jt = rj("pwn/got_plan.py", "--file", p, "--symbol", "printf", "--target", "0x404030")
    assert jt["bytes_to_overwrite"] == 1 and jt["partial_overwrite_ok"] is True and jt["verdict"] == "partial", jt
    jt2 = rj("pwn/got_plan.py", "--file", p, "--symbol", "printf", "--target", "0x405130")
    assert jt2["bytes_to_overwrite"] >= 2, jt2
    # 不存在的符号
    assert rj("pwn/got_plan.py", "--file", p, "--symbol", "nope", expect=2)["ok"] is False
    # 非 ELF / 缺文件 / 坏 target
    assert rj("pwn/got_plan.py", "--file", wf("x.bin", b"hello"), expect=2)["ok"] is False
    assert rj("pwn/got_plan.py", "--file", os.path.join(TMP, "missing.elf"), expect=2)["ok"] is False
    assert rj("pwn/got_plan.py", "--file", p, "--symbol", "printf", "--target", "zzz", expect=2)["ok"] is False


def test_stack_pivot_calc():
    j = rj("pwn/stack_pivot_calc.py", "--offset", "40", "--bss", "0x404800", "--mode", "leave")
    assert j["ok"] and j["rsp_after_pivot"] == "0x404808" and j["first_ret_slot"] == "0x404808"
    assert j["payload_min_bytes"] == 56 and len(j["layout"]) == 6
    assert j["layout"][1]["slot"] == "bss+0x8"
    for mode in ("xchg", "poprsp"):
        jm = rj("pwn/stack_pivot_calc.py", "--offset", "24", "--bss", "0x404800", "--mode", mode)
        assert jm["rsp_after_pivot"] == "0x404800" and jm["first_ret_slot"] == "0x404800"
        assert jm["payload_min_bytes"] == 24 + 16
    # 边界：offset 0 可以，负值/超大报错；slots 范围
    assert rj("pwn/stack_pivot_calc.py", "--offset", "0", "--bss", "0x1000")["payload_min_bytes"] == 16
    assert rj("pwn/stack_pivot_calc.py", "--offset", "-1", "--bss", "0x1000", expect=2)["ok"] is False
    assert rj("pwn/stack_pivot_calc.py", "--offset", "999999", "--bss", "0x1000", expect=2)["ok"] is False
    assert rj("pwn/stack_pivot_calc.py", "--offset", "8", "--bss", "0x1000", "--slots", "0", expect=2)["ok"] is False
    assert rj("pwn/stack_pivot_calc.py", "--offset", "8", "--bss", "0x1000", "--slots", "65", expect=2)["ok"] is False
    # 十进制 bss 也可
    assert rj("pwn/stack_pivot_calc.py", "--offset", "8", "--bss", "4198400")["bss"] == "0x401000"


def test_r35_fuzz_no_traceback():
    rels = ["pwn/libc_id.py", "pwn/rop_planner.py", "pwn/got_plan.py", "pwn/stack_pivot_calc.py"]
    for rel in rels:
        for args in ([], ["--json"], ["--json", "--file", os.path.join(TMP, "nope")],
                     ["--json", "--last12", "zz"], ["--json", "--offset", "x", "--bss", "y"]):
            try:
                code, out, err = run(rel, *args, timeout=20)
            except subprocess.TimeoutExpired:
                raise AssertionError("timeout: %s %r" % (rel, args))
            assert code in (0, 1, 2), (rel, args, code)
            assert "Traceback (most recent call last):" not in err, (rel, args, err[-300:])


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