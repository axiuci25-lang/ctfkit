#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r24_invariants.py — 第 24 轮（猴子视角自驱）：把第 24 轮修过的 bug 与隐式不变量钉成属性测试。

覆盖的隐式不变量：
  INV-A（配方）  每个配方 steps 里引用的 {变量} 必须在 vars 里声明；步骤首 token 是 manifest 里的工具；--flag 必须是该工具声明的参数键；
                 配方 category 必须是 manifest 方向；name 与文件名一致；vars 每项有 name/label/example。
  INV-B（参数）  manifest 里声明为 --json 布尔开关的工具（且源码用 argparse）的每个非位置参数键，必须在脚本文本里以 --<key>（短键 -<key>）真实存在。
  INV-C（ABI）   bc_abi_encode → bc_abi_decode 随机往返性质（固定种子 40 组：标量 / 动态 string·bytes / 静态·动态数组 / 嵌套）。
  INV-C2（ABI 黄金向量）第 24 轮修过的 3 个数组语义 bug → 4 组已知向量回归（head_size / string[2] / 嵌套静态数组 stride / 动态数组套静态数组）。
  INV-D（RLP）   bc_rlp 编码→解码往返性质（60 组随机 bytes/嵌套列表，含 0/1/55/56/200 字节边界），consumed == len 无尾随。
  INV-E（EIP-55）eip55 幂等 + 大小写不敏感（随机 30 个 20 字节地址：eip55(eip55(a)) == eip55(a)，eip55(小写/大写) 相同）。
  INV-F（兜底）  第 24 轮加过 guard 的 23 个 legacy reverse 脚本：给不存在的文件/目录当输入，不出现 Python Traceback、退出码 ∈ {0,1,2}、且 stderr+stdout 有友好报错。
  INV-G（JSON 契约）packer_id --json：坏文件 → {"ok": false} 且退出 2；缺参数 → {"ok": false} 且退出 2；run_report 写文件失败（--json）→ {"ok": false}。
  INV-H（猴子）  tools/monkey_cli.py 对全部 265 个非联网工具（第 42 轮 automation +10 中 9 个离线；联网工具 62 个） × 3 轮随机乱传参数：0 违例（无 Traceback / 无坏 JSON / 无超时 / 退出码仅 0·1·2）。
  INV-H2（检测器精度）traceback 判定只认 Traceback (most recent call last): 头，普通输出里的 Traceback 单词不算崩溃。
  INV-I（第 33 轮 monkey 修 bug）pipeline_parallel 步骤里未闭合引号 → 不 Traceback、退出码 2、--json 输出 {"ok": false}。
"""
import json
import os
import random
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TOOLS = os.path.join(ROOT, "tools")
TMP = tempfile.mkdtemp(prefix="ctfkit-r24-inv-")
sys.path.insert(0, os.path.join(SCRIPTS, "blockchain"))


def run(cmd_list, timeout=90, cwd=None):
    p = subprocess.run([sys.executable] + cmd_list, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=cwd or ROOT)
    return p.returncode, p.stdout, p.stderr


def load_manifest():
    return json.load(open(os.path.join(SCRIPTS, "manifest.json"), encoding="utf-8"))


# ── INV-A：配方隐式不变量 ─────────────────────────────────────────────────────
def test_recipe_invariants():
    m = load_manifest()
    by = {t["id"]: t for t in m["tools"]}
    cats = {d["id"] for d in m["directions"]}
    files = sorted(f for f in os.listdir(os.path.join(ROOT, "recipes")) if f.endswith(".json"))
    assert len(files) == 23, len(files)  # 第 28 轮 +watch_url_triage / watch_full_triage
    problems = []
    for fn in files:
        r = json.load(open(os.path.join(ROOT, "recipes", fn), encoding="utf-8"))
        name = fn[:-5]
        if r.get("name") != name:
            problems.append((fn, "name!=filename", r.get("name")))
        if r.get("category") not in cats:
            problems.append((fn, "bad-category", r.get("category")))
        vnames = set()
        for v in r.get("vars") or []:
            if not (v.get("name") and v.get("label") and v.get("example")):
                problems.append((fn, "var-missing-field", v))
            vnames.add(v.get("name"))
        if not vnames:
            problems.append((fn, "no-vars"))
        for step in r.get("steps") or []:
            toks = step.split()
            if not toks:
                problems.append((fn, "empty-step"))
                continue
            tid = toks[0]
            if tid not in by:
                problems.append((fn, "unknown-tool", tid))
                continue
            keys = {a["key"] for a in by[tid]["args"]}
            for used in set(re.findall(r"\{(\w+)\}", step)) - vnames:
                problems.append((fn, tid, "undeclared-var", used))
            for tk in toks[1:]:
                if tk.startswith("--"):
                    k = tk[2:]
                    if k not in keys and k != "json":
                        problems.append((fn, tid, "flag-not-in-args", k))
            for key_pat in re.findall(r"--([a-zA-Z0-9_-]+)", step):
                if key_pat not in keys and key_pat != "json":
                    problems.append((fn, tid, "flag-not-in-args", key_pat))
    assert problems == [], problems[:10]


# ── INV-B：manifest 参数键必须在脚本源码里真实存在 ─────────────────────────────
def test_manifest_args_have_flags():
    m = load_manifest()
    checked, bad = 0, []
    for t in m["tools"]:
        hasj = any(a["key"] == "json" and a["type"] == "check" for a in t["args"])
        if not hasj:
            continue
        p = os.path.join(SCRIPTS, t["entry"])
        if not os.path.isfile(p):
            continue
        src = open(p, "rb").read().decode("utf-8", "replace")
        if "argparse" not in src:
            continue
        checked += 1
        for a in t["args"]:
            if a.get("positional"):
                continue
            k = a["key"]
            needle = k if k.startswith("-") else ("--" + k)  # 短键（-C / -n / -o）本身就是 flag；长键前面加 --
            if needle not in src:
                bad.append((t["id"], k))
    assert checked == 280, checked
    assert bad == [], bad[:20]


# ── INV-C：ABI 往返性质 ──────────────────────────────────────────────────────
def _norm_expected(tp, v):
    k = tp[0]
    if k in ("uint", "int"):
        return str(int(v))
    if k == "bool":
        return bool(v)
    if k == "address":
        return "0x" + v[2:].lower()
    if k == "bytesN":
        return "0x" + v[2:].lower()
    if k == "bytes":
        return "0x" + v[2:].lower()
    if k == "string":
        return v
    if k == "array":
        return [_norm_expected(tp[1], x) for x in v]
    raise AssertionError(tp)


def _decode_values(types_str, raw):
    import bc_abi_decode as D
    kinds = [D.parse_type(t) for t in types_str.split(",")]
    out, off = [], 0
    for kd in kinds:
        v, off = D.decode_one(kd, raw, off, 0)
        out.append(v)
    return out


def test_abi_roundtrip_property():
    import bc_abi_encode as E
    rnd = random.Random(20261217)

    def gen_scalar():
        pick = rnd.choice(["uint8", "uint256", "int64", "int256", "address", "bool", "bytes4", "bytes32"])
        if pick == "uint8":
            return "uint8", rnd.randint(0, 255)
        if pick == "uint256":
            return "uint256", rnd.choice([0, 1, 2 ** 255, rnd.randint(0, 2 ** 256 - 1)])
        if pick == "int64":
            return "int64", rnd.randint(-(2 ** 63), 2 ** 63 - 1)
        if pick == "int256":
            return "int256", rnd.choice([-(2 ** 255), -1, 0, 2 ** 255 - 1, rnd.randint(-(2 ** 200), 2 ** 200)])
        if pick == "address":
            return "address", "0x" + bytes(rnd.randint(0, 255) for _ in range(20)).hex()
        if pick == "bool":
            return "bool", rnd.choice([True, False])
        if pick == "bytes4":
            return "bytes4", "0x" + rnd.randbytes(4).hex()
        return "bytes32", "0x" + rnd.randbytes(32).hex()

    def gen_type(depth=0):
        if depth < 2 and rnd.random() < 0.28:
            inner_t, inner_v = gen_type(depth + 1)
            if rnd.random() < 0.5:
                n = rnd.randint(0, 3)
                vals = [gen_value_for(inner_t) for _ in range(n)]
                return "%s[]" % inner_t, vals
            n = rnd.randint(1, 2)
            vals = [gen_value_for(inner_t) for _ in range(n)]
            return "%s[%d]" % (inner_t, n), vals
        if rnd.random() < 0.2:
            return ("string", [rnd.choice(["", "hello", "中文🙈", "x" * 40, "a b c"])
                               for _ in range(1)][0])
        if rnd.random() < 0.15:
            return ("bytes", "0x" + rnd.randbytes(rnd.choice([0, 1, 5, 33])).hex())
        return gen_scalar()

    def gen_value_for(type_str):
        tp = E.parse_type(type_str)
        k = tp[0]
        if k == "string":
            return rnd.choice(["", "hello", "中文🙈", "x" * 40, "a b c"])
        if k == "bytes":
            return "0x" + rnd.randbytes(rnd.choice([0, 1, 5, 33])).hex()
        if k == "array":
            if tp[2] is None:
                return [gen_value_for(_type_to_str(tp[1])) for _ in range(rnd.randint(0, 3))]
            return [gen_value_for(_type_to_str(tp[1])) for _ in range(tp[2])]
        t, v = gen_scalar()
        # 兼容：标量生成可能与请求类型不同，这里按类型重新取值
        if k == "uint":
            return rnd.randint(0, min(2 ** 256 - 1, 2 ** tp[1] - 1))
        if k == "int":
            return rnd.randint(-(2 ** (tp[1] - 1)), 2 ** (tp[1] - 1) - 1)
        if k == "address":
            return "0x" + bytes(rnd.randint(0, 255) for _ in range(20)).hex()
        if k == "bool":
            return rnd.choice([True, False])
        if k == "bytesN":
            return "0x" + rnd.randbytes(tp[1]).hex()
        raise AssertionError((type_str, tp))

    def _type_to_str(tp):
        k = tp[0]
        if k == "uint":
            return "uint%d" % tp[1]
        if k == "int":
            return "int%d" % tp[1]
        if k == "bytesN":
            return "bytes%d" % tp[1]
        if k == "array":
            return "%s[%s]" % (_type_to_str(tp[1]), "" if tp[2] is None else tp[2])
        return k

    def expected_of(tp, v):
        k = tp[0]
        if k == "array":
            return [expected_of(tp[1], x) for x in v]
        return _norm_expected(tp, v)

    cases = 0
    for _ in range(40):
        n = rnd.randint(1, 4)
        types_str, vals, exps = [], [], []
        for _i in range(n):
            t_str, v = gen_type()
            types_str.append(t_str)
            vals.append(v)
            exps.append(expected_of(E.parse_type(t_str), v))
        ts = ",".join(types_str)
        body = E.encode_args([E.parse_type(t) for t in ts.split(",")], vals)
        assert len(body) % 32 == 0, (ts, len(body))
        try:
            got = _decode_values(ts, body)
        except Exception as e:
            raise AssertionError("decode failed: %s | types=%s | len=%d | vals=%r" % (e, ts, len(body), vals))
        assert got == exps, (ts, vals, exps, got)
        cases += 1
    assert cases == 40


# ── INV-D：RLP 往返性质 ──────────────────────────────────────────────────────
def test_rlp_roundtrip_property():
    import bc_rlp
    rnd = random.Random(4242)

    def gen(depth=0):
        r = rnd.random()
        if depth < 2 and r < 0.35:
            return [gen(depth + 1) for _ in range(rnd.randint(0, 4))]
        ln = rnd.choice([0, 1, 2, 31, 54, 55, 56, 57, 120, 300])
        b = rnd.randbytes(ln)
        if ln == 1 and b[0] < 0x80:
            return b  # 单字节 <0x80：编码时原样输出，解码也是同一字节
        return b

    def norm(x):
        if isinstance(x, list):
            return [norm(i) for i in x]
        return bytes(x)

    for _ in range(60):
        item = gen()
        enc = bc_rlp.rlp_encode(item)
        dec, off = bc_rlp.rlp_decode_one(enc, 0)
        assert off == len(enc), (item, len(enc), off)
        assert norm(dec) == norm(item), (item, dec)
        # 再把解码结果编码一遍必须与第一次完全一致（规范编码唯一性）
        assert bc_rlp.rlp_encode(dec) == enc
    # 边界：0 与空字节都编码为 0x80；空列表 0xc0
    assert bc_rlp.rlp_encode(b"") == b"\x80" and bc_rlp.rlp_encode([]) == b"\xc0"
    assert bc_rlp.rlp_encode(0) == b"\x80" and bc_rlp.rlp_encode(b"\x00") == b"\x00"


# ── INV-E：EIP-55 幂等 / 大小写不敏感 ───────────────────────────────────────
def test_eip55_idempotent_property():
    import bc_address
    rnd = random.Random(7)
    for _ in range(30):
        raw = rnd.randbytes(20).hex()
        cs = bc_address.eip55(raw)
        assert cs == bc_address.eip55(raw.upper())  # 大小写不敏感
        assert bc_address.eip55(cs[2:]) == cs  # 幂等：把校验和地址（去掉 0x）再喂一遍结果不变
        assert cs[2:].lower() == raw and len(cs) == 42


# ── INV-F：23 个 legacy reverse 脚本的兜底行为 ───────────────────────────────
LEGACY = ["reverse/14_antidebug/antidebug_scan.py", "reverse/11_ctf_misc/archive_probe.py", "reverse/10_batch/batch_collect.py",
          "reverse/04_entropy/entropy_map.py", "reverse/01_filesig/fileheader_dump.py", "reverse/05_hash/hash_all.py",
          "reverse/13_iat/iat_dump.py", "reverse/13_iat/iat_repair_helper.py", "reverse/01_filesig/magic_sniff.py",
          "reverse/07_disasm/objdump_parse.py", "reverse/04_entropy/packer_heuristic.py", "reverse/12_unpack/packer_id.py",
          "reverse/16_patch/patch_diff.py", "reverse/11_ctf_misc/pcap_prefilter.py", "reverse/02_peelf/pe_parse.py",
          "reverse/17_report/report_html.py", "reverse/15_yara/rule_lint.py", "reverse/02_peelf/rva_convert.py",
          "reverse/03_strings/secret_scan.py", "reverse/11_ctf_misc/stego_check.py", "reverse/03_strings/unicode_extract.py",
          "reverse/12_unpack/upx_helper.py", "reverse/06_codec/xor_brute.py"]
NOPE = os.path.join(TMP, "__no_such_file__.bin")


def test_legacy_scripts_no_traceback():
    for rel in LEGACY:
        p = os.path.join(SCRIPTS, rel)
        assert os.path.isfile(p), rel
        src = open(p, "rb").read().decode("utf-8", "replace")
        assert "第 24 轮猴子测试兜底" in src, rel
        code, out, err = run([p, NOPE], timeout=30)
        assert "Traceback" not in out and "Traceback" not in err, (rel, out[-200:], err[-200:])
        assert code in (0, 1, 2), (rel, code)
        assert ("[!]" in out + err) or code == 0, (rel, code, out[-120:], err[-120:])


# ── INV-G：JSON 失败契约（第 24 轮修的两处）────────────────────────────────────
def test_packer_id_and_run_report_json_contract():
    pid = os.path.join(SCRIPTS, "reverse/12_unpack/packer_id.py")
    badfile = os.path.join(TMP, "not_pe.bin")
    open(badfile, "wb").write(b"just some text, not a PE")
    code, out, err = run([pid, badfile, "--json"], timeout=30)
    j = json.loads(out)
    assert code == 2 and j["ok"] is False and "PE" in j["error"], (code, out, err[-200:])
    code2, out2, err2 = run([pid, "--json"], timeout=30)
    j2 = json.loads(out2)
    assert code2 == 2 and j2["ok"] is False, (code2, out2)
    # packer_id --json out.json 文件模式仍可用
    outp = os.path.join(TMP, "packer_out.json")
    code3, out3, err3 = run([pid, badfile, "--json", outp], timeout=30)
    assert code3 == 2 and json.load(open(outp, encoding="utf-8"))["ok"] is False if os.path.exists(outp) else code3 == 2
    # run_report：--json + 写文件失败（用非法路径作 out）→ 输出合法 JSON {"ok": false}
    rr = os.path.join(SCRIPTS, "automation/run_report.py")
    bad_out = os.path.join(TMP, "a" * 300, "x.md")
    code4, out4, err4 = run([rr, "--json", "--out", bad_out], timeout=30)
    j4 = json.loads(out4)
    assert code4 == 2 and j4["ok"] is False and "写文件失败" in j4["error"], (code4, out4[:200], err4[-200:])


# ── INV-H：猴子测试全量通过 ──────────────────────────────────────────────────
def test_monkey_cli_all_non_network_tools_clean():
    report = os.path.join(TMP, "monkey_report.json")
    code, out, err = run([os.path.join(TOOLS, "monkey_cli.py"), "--report", report], timeout=420)
    rep = json.load(open(report, encoding="utf-8"))
    assert code == 0, (out[-800:], err[-300:])
    assert rep["violations"] == [], rep["violations"][:8]
    assert rep["tools"] == 265 and rep["runs"] == 795, (rep["tools"], rep["runs"])
    assert set(rep["rc_stats"]) <= {"0", "1", "2"}, rep["rc_stats"]


# ── INV-C2：第 24 轮修过的 3 个 ABI 数组语义 bug → 黄金向量回归 ────────────────
def test_abi_array_semantics_golden_vectors():
    """每个修过的 bug 都钉成一条已知向量，防止回归：
    ① encode head_size 不再假设每参 32 字节（uint256[2] 占 64 字节 head → string 偏移 0x60 而非 0x40）；
    ② 固定长度数组元素为动态类型（string[2]）时，头部是 2 个偏移字、无长度前缀；
    ③ 嵌套静态数组 stride = static_size（uint256[2][2] → 1,2,3,4）；动态数组元素为静态数组紧凑排布（bytes32[2][]）。
    """
    import bc_abi_encode as E
    W = lambda n: "%064x" % n  # noqa: E731
    vectors = [
        ("uint256[2],string", [[1, 2], "hi"],
         W(1) + W(2) + W(0x60) + W(2) + "6869" + "00" * 30),
        ("string[2]", [["a", "bb"]],
         W(0x20) + W(0x40) + W(0x80) + W(1) + "61" + "00" * 31 + W(2) + "6262" + "00" * 30),
        ("uint256[2][2]", [[[1, 2], [3, 4]]],
         W(1) + W(2) + W(3) + W(4)),
        ("bytes32[2][]", [[["0x" + "78" * 32, "0x" + "79" * 32]]],
         W(0x20) + W(1) + "78" * 32 + "79" * 32),
    ]
    for types, vals, expected_hex in vectors:
        body = E.encode_args([E.parse_type(t) for t in types.split(",")], vals)
        assert body.hex() == expected_hex, (types, body.hex(), expected_hex)
        got = _decode_values(types, body)
        assert got == _norm_expected_vals(E.parse_type, types, vals), (types, got)


def _norm_expected_vals(parse_type, types, vals):
    def exp(tp, v):
        k = tp[0]
        if k == "array":
            return [exp(tp[1], x) for x in v]
        return _norm_expected(tp, v)
    return [exp(parse_type(t), v) for t, v in zip(types.split(","), vals)]


# ── INV-H2：猴子检测器精度（防止把普通输出里的 "Traceback" 字样当崩溃） ────────
def test_monkey_traceback_detector_precision():
    """第 24 轮 verify 踩到的假阳性：strings_scan 扫 README.md（里面写了 bug 说明「无 Traceback」）
    把单词 Traceback 当普通字符串打印 → 旧逻辑 `"Traceback" in out` 误报 3 条崩溃。
    不变量：只有真正的 `Traceback (most recent call last):` 头才算 traceback。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location("monkey_cli", os.path.join(TOOLS, "monkey_cli.py"))
    M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
    assert not M.TRACEBACK_RE.search("---- 共 735 条 ----\n  Traceback\n  }\n")
    assert not M.TRACEBACK_RE.search("[!] 说明：脚本不打印 Traceback（见 README）")
    assert M.TRACEBACK_RE.search("Traceback (most recent call last):\n  File \"x.py\", line 1\nZeroDivisionError: boom")
    assert M.TRACEBACK_RE.search("前置日志\nTraceback (most recent call last):\nValueError: x")


# ── INV-I：第 33 轮 monkey 发现的真 bug（auto_pipeline_parallel junk-all 未闭合引号 ValueError） ──
def test_pipeline_parallel_bad_quote_rc2():
    script = os.path.join(SCRIPTS, "automation", "pipeline_parallel.py")
    for args in (["--steps", 'abc "unclosed', "--json"], ["--steps", 'abc "unclosed'], ["--steps", " ; ; ", "--json"]):
        p = subprocess.run([sys.executable, script] + args, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=30, cwd=ROOT)
        assert p.returncode == 2, (args, p.returncode, p.stderr[-300:])
        assert "Traceback (most recent call last):" not in p.stderr, (args, p.stderr[-300:])
        if "--json" in args:
            j = json.loads(p.stdout)
            assert j["ok"] is False and j.get("error"), j
    # 合法步骤仍能跑通（单步 echo 类工具）
    p = subprocess.run([sys.executable, script, "--steps", 'auto_recipe_list --json', "--workers", "1", "--json"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, cwd=ROOT)
    assert p.returncode in (0, 1) and "Traceback (most recent call last):" not in p.stderr, (p.returncode, p.stderr[-300:])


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