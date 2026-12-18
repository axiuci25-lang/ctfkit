#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r20_kernel_tools.py — 第 20 轮 内核扩到 20（每子类 +1）：banner_parse / race_plan / system_map / pivot_plan 行为测试。"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r20-kernel-")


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


def test_banner_parse():
    banner = "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 flag{ban_ner}"
    j = run_json("kernel/banner_parse.py", "--text", banner)
    assert j["ok"] and j["version"] == "5.15.0-91-generic" and (j["major"], j["minor"], j["patch"]) == (5, 15, 0), j
    assert j["gcc"] == "11.4.0" and j["build_number"] == 101 and j["smp"] is True, j
    assert j["build_date"] == "Tue Nov 14 13:30:08 UTC 2023" and j["distro_guess"] == "Ubuntu", j
    assert j["flags"] == ["flag{ban_ner}"], j["flags"]
    # PREEMPT 变体 + 从文件读
    p = write("dmesg.txt", b"[    0.000000] Linux version 6.6.14 (ctf@gcc) (gcc 13.2.0) #1 SMP PREEMPT_DYNAMIC Debian 6.6.14-1 (2024-01-25)\n")
    j2 = run_json("kernel/banner_parse.py", "--file", p)
    assert j2["version"] == "6.6.14" and j2["preempt"] == "PREEMPT_DYNAMIC" and j2["distro_guess"] == "Debian", j2
    assert j2["build_number"] == 1 and j2["build_date"] == "", j2  # Debian 风格日期 (2024-01-25) 不是 ctime 格式 → 留空
    # 无内核信息报错
    code, out, _ = run("kernel/banner_parse.py", "--text", "nothing here")
    assert code == 1 and json.loads(out)["ok"] is False, (code, out)


def test_race_plan():
    j = run_json("kernel/race_plan.py", "--bug", "uaf", "--primitive", "rip", "--mitigations", "smep,smap,kaslr")
    assert j["ok"] and len(j["routes"]) >= 2 and j["routes"][0]["name"].startswith("tty_struct"), j
    assert all(r["steps"] and r["pitfalls"] for r in j["routes"]), j["routes"]
    assert any("KASLR" in n for n in j["notes"]) and any("SMEP+SMAP" in n for n in j["notes"]), j["notes"]
    j2 = run_json("kernel/race_plan.py", "--bug", "oob", "--primitive", "write")
    assert any("modprobe_path" in r["name"] or "cred" in r["name"] for r in j2["routes"]), j2["routes"]
    assert any("protect_check" in n for n in j2["notes"]), j2["notes"]
    j3 = run_json("kernel/race_plan.py", "--bug", "double-free", "--primitive", "arbitrary-rw", "--mitigations", "cfi,kpti")
    assert any("CFI" in n for n in j3["notes"]) and any("KPTI" in n for n in j3["notes"]), j3["notes"]
    # 非法 bug 值 argparse 退出码 2
    code, out, err = run("kernel/race_plan.py", "--bug", "xxx")
    assert code == 2, (code, out, err[:200])


def test_system_map():
    smap = "\n".join([
        "ffffffff81000000 T _stext",
        "ffffffff8109a2c0 T commit_creds",
        "ffffffff8109a380 T prepare_kernel_cred",
        "ffffffff81a3a1c0 D modprobe_path",
        "ffffffff81000080 t early_setup",
    ]).encode()
    p = write("System.map", smap)
    j = run_json("kernel/system_map.py", "--file", p, "--symbol", "cred")
    assert j["ok"] and j["symbols_total"] == 5 and [m["name"] for m in j["matches"]] == ["commit_creds", "prepare_kernel_cred"], j["matches"]
    j2 = run_json("kernel/system_map.py", "--file", p, "--addr", "0xffffffff8109a2e0")
    r = j2["resolve"]
    assert r["name"] == "commit_creds" and r["offset"] == "0x20" and r["next_symbol"] == "prepare_kernel_cred", r
    assert r["next_addr"] == "0xffffffff8109a380" and r["symbol_addr"] == "0xffffffff8109a2c0", r
    j3 = run_json("kernel/system_map.py", "--file", p, "--grep", "^modprobe")
    assert [m["name"] for m in j3["matches"]] == ["modprobe_path"] and j3["matches"][0]["type"] == "D", j3["matches"]
    code, out, _ = run("kernel/system_map.py", "--file", write("bad.map", b"no symbols here\n"))
    assert code == 1 and json.loads(out) == {"ok": False, "error": "没解析出任何符号行（格式应为 `地址 类型 名字`）"}, (code, out)


def test_pivot_plan():
    j = run_json("kernel/pivot_plan.py", "--gadget", "leave-ret", "--buf", "0x601000", "--chain-length", "4")
    assert j["ok"] and j["total_bytes"] == 40 and len(j["layout"]) == 5, j
    assert j["layout"][0]["offset"] == "buf+0x00" and "junk" in j["layout"][0]["what"], j["layout"][0]
    assert j["layout"][1]["offset"] == "buf+0x08" and "chain[0]" in j["layout"][1]["what"], j["layout"][1]
    assert j["layout"][4]["offset"] == "buf+0x20" and j["layout"][4]["example"] == "<0x601020>", j["layout"][4]
    j2 = run_json("kernel/pivot_plan.py", "--gadget", "xchg-rsp-rax", "--buf", "0x700000", "--chain-length", "3")
    assert j2["total_bytes"] == 24 and j2["layout"][0]["offset"] == "buf+0x00" and "chain[0]" in j2["layout"][0]["what"], j2
    assert "rax = buf" in j2["need"], j2["need"]
    # 未对齐的 buf 被拒
    code, out, _ = run("kernel/pivot_plan.py", "--gadget", "leave-ret", "--buf", "0x601004")
    assert code == 2 and json.loads(out)["ok"] is False and "对齐" in json.loads(out)["error"], out
    # 非十六进制
    code2, out2, _ = run("kernel/pivot_plan.py", "--gadget", "leave-ret", "--buf", "zzz")
    assert code2 == 2 and json.loads(out2)["ok"] is False, out2


def test_r20_kernel_help():
    for s in ("banner_parse", "race_plan", "system_map", "pivot_plan"):
        code, out, err = run("kernel/%s.py" % s, "--help", with_json=False)
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, err[:200])
    assert run("kernel/system_map.py", "--file", os.path.join(TMP, "nope.map"))[0] == 2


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