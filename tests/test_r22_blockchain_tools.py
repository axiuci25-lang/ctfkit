#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r22_blockchain_tools.py — 第 22 轮 blockchain 扩到 16（4 子类×4）新增 8 个脚本的行为测试：
bc_abi_encode / bc_ecdsa_tool / bc_ecdsa_nonce_reuse / bc_create_addr / bc_bytecode_scan / bc_event_decode / bc_selector_id / bc_bip39_bip32。"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BC = os.path.join(ROOT, "scripts", "blockchain")
sys.path.insert(0, BC)
import bc_keccak  # noqa: E402
import bc_address  # noqa: E402

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def run(script, *args, with_json=True, timeout=90):
    cmd = [sys.executable, os.path.join(BC, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-500:], err[-300:])
    return json.loads(out)


def word(n: int) -> str:
    return "%064x" % (n % (1 << 256))


def test_bc_abi_encode():
    # transfer(address,uint256) + selector
    j = run_json("bc_abi_encode.py", "--types", "address,uint256",
                 "--values", '["0xdeadbeef00000000000000000000000000000000", "10"]', "--selector", "transfer(address,uint256)")
    assert j["ok"] and j["selector"] == "0xa9059cbb", j
    assert j["hex"] == "0xa9059cbb" + "00" * 12 + "deadbeef" + "00" * 16 + word(10) and j["length"] == 68, j["hex"]
    # 与 bc_abi_decode 互逆：bool,int256,bytes4,uint256[]
    je = run_json("bc_abi_encode.py", "--types", "bool,int256,bytes4,uint256[]", "--values", '[true, "-2", "0xdeadbeef", [7, 8]]')
    jd = run_json("bc_abi_decode.py", "--types", "bool,int256,bytes4,uint256[]", "--data", je["hex"])
    assert jd["values"] == [True, "-2", "0xdeadbeef", ["7", "8"]], (jd, je)
    # 动态 string 在静态参数前面：head 偏移要 32*len(types)+tail 起算
    je2 = run_json("bc_abi_encode.py", "--types", "string,uint256", "--values", '["hello", 5]')
    assert je2["hex"] == "0x" + word(64) + word(5) + word(5) + b"hello".ljust(32, b"\x00").hex(), je2["hex"]
    assert run_json("bc_abi_decode.py", "--types", "string,uint256", "--data", je2["hex"])["values"] == ["hello", "5"]
    # 嵌套动态数组 string[]
    je3 = run_json("bc_abi_encode.py", "--types", "string[]", "--values", '[["a", "bc"]]')
    assert run_json("bc_abi_decode.py", "--types", "string[]", "--data", je3["hex"])["values"] == [["a", "bc"]], je3
    # 固定数组 uint256[2] / address[2]
    je4 = run_json("bc_abi_encode.py", "--types", "uint256[2],address[2]", "--values", '[[1, 2], ["0x0000000000000000000000000000000000000011", "0x0000000000000000000000000000000000000022"]]')
    jd4 = run_json("bc_abi_decode.py", "--types", "uint256[2],address[2]", "--data", je4["hex"])
    assert jd4["values"] == [["1", "2"], ["0x0000000000000000000000000000000000000011", "0x0000000000000000000000000000000000000022"]], jd4
    # 错误：个数不齐 / 越界 / 非法类型 / 非法 JSON
    assert run("bc_abi_encode.py", "--types", "uint256,bool", "--values", "[1]")[0] == 2
    assert run("bc_abi_encode.py", "--types", "uint8", "--values", "[300]")[0] == 2
    assert run("bc_abi_encode.py", "--types", "uint8", "--values", "[-1]")[0] == 2
    assert run("bc_abi_encode.py", "--types", "tuple", "--values", "[[1]]")[0] == 2
    assert run("bc_abi_encode.py", "--types", "uint256", "--values", "not json")[0] == 2
    assert run("bc_abi_encode.py", "--types", "bytes2", "--values", '["0xdeadbeef"]')[0] == 2


def test_bc_ecdsa_tool():
    priv = "0" * 63 + "1"
    h = "0x" + bc_keccak.keccak256(b"hello ctfkit").hex()
    js = run_json("bc_ecdsa_tool.py", "--mode", "sign", "--private-key", priv, "--hash", h)
    assert js["ok"] and js["v"] in (27, 28) and js["low_s"] is True, js
    assert js["address"] == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", js
    assert js["public_key"].startswith("04") and len(js["public_key"]) == 130, js
    # 确定性同 k：再签一次 r/s 一致
    js2 = run_json("bc_ecdsa_tool.py", "--mode", "sign", "--private-key", priv, "--hash", h)
    assert js2["r"] == js["r"] and js2["s"] == js["s"] and js2["v"] == js["v"], js2
    # 验签正确 / 错 hash / 篡改 s
    jv = run_json("bc_ecdsa_tool.py", "--mode", "verify", "--pubkey", js["public_key"], "--hash", h, "--r", js["r"], "--s", js["s"])
    assert jv["valid"] is True and jv["address"] == js["address"], jv
    h2 = "0x" + bc_keccak.keccak256(b"other msg").hex()
    assert run_json("bc_ecdsa_tool.py", "--mode", "verify", "--pubkey", js["public_key"], "--hash", h2, "--r", js["r"], "--s", js["s"])["valid"] is False
    bad_s = "0x%064x" % ((int(js["s"], 16) + 1) % N)
    assert run_json("bc_ecdsa_tool.py", "--mode", "verify", "--pubkey", js["public_key"], "--hash", h, "--r", js["r"], "--s", bad_s)["valid"] is False
    # 只给地址：无法验签 → valid None + note
    ja = run_json("bc_ecdsa_tool.py", "--mode", "verify", "--address", js["address"], "--hash", h, "--r", js["r"], "--s", js["s"])
    assert ja["valid"] is None and ja["address"].lower() == js["address"].lower(), ja
    # recover → 公钥和地址还原
    jr = run_json("bc_ecdsa_tool.py", "--mode", "recover", "--hash", h, "--r", js["r"], "--s", js["s"], "--v", str(js["v"]))
    assert jr["public_key"] == js["public_key"] and jr["address"] == js["address"], jr
    # 手动 k 也成立（k=2 → R = 2G，x 已知）
    jk = run_json("bc_ecdsa_tool.py", "--mode", "sign", "--private-key", priv, "--hash", h, "--k", "2")
    assert jk["r"] == "0x%064x" % (bc_address.ec_mul(2)[0] % N), jk
    # 错误输入
    assert run("bc_ecdsa_tool.py", "--mode", "sign", "--hash", h)[0] == 2
    assert run("bc_ecdsa_tool.py", "--mode", "sign", "--private-key", "00", "--hash", h)[0] == 2
    assert run("bc_ecdsa_tool.py", "--mode", "sign", "--private-key", priv, "--hash", "0x1234")[0] == 2
    assert run("bc_ecdsa_tool.py", "--mode", "verify", "--pubkey", "04" + "00" * 64, "--hash", h, "--r", js["r"], "--s", js["s"])[0] == 2
    assert run("bc_ecdsa_tool.py", "--mode", "recover", "--hash", h, "--r", js["r"], "--s", js["s"], "--v", "99")[0] == 2


def test_bc_ecdsa_nonce_reuse():
    d, k, z1, z2 = 7, 123456, 1111, 2222
    r = bc_address.ec_mul(k)[0] % N
    s1 = (pow(k, -1, N) * (z1 + r * d)) % N
    s2 = (pow(k, -1, N) * (z2 + r * d)) % N
    j = run_json("bc_ecdsa_nonce_reuse.py", "--r", hex(r), "--s1", hex(s1), "--s2", hex(s2), "--z1", hex(z1), "--z2", hex(z2))
    assert j["ok"] and int(j["k"], 16) == k and int(j["private_key"], 16) == d and j["consistent"] is True, j
    pt = bc_address.ec_mul(d)
    expect_addr = bc_address.eip55(bc_keccak.keccak256(pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big"))[12:].hex())
    assert j["address"] == expect_addr, (j["address"], expect_addr)
    # s1 == s2 → 无法解
    assert run("bc_ecdsa_nonce_reuse.py", "--r", hex(r), "--s1", hex(s1), "--s2", hex(s1), "--z1", hex(z1), "--z2", hex(z2))[0] == 2
    assert run("bc_ecdsa_nonce_reuse.py", "--r", "zz", "--s1", "0x1", "--s2", "0x2", "--z1", "0x3", "--z2", "0x4")[0] == 2


def test_bc_create_addr():
    # EIP-1014 官方向量：deployer 0x0、salt 0、init_code 0x00 → 0x4D1A2e2bB4F88F0250f26Ffff098B0b30B26BF38
    j = run_json("bc_create_addr.py", "--mode", "create2", "--deployer", "0x" + "00" * 20, "--salt", "0x" + "00" * 32, "--init-code", "0x00")
    assert j["address"] == "0x4D1A2e2bB4F88F0250f26Ffff098B0b30B26BF38", j
    ich = bc_keccak.keccak256(b"\x00").hex()
    j2 = run_json("bc_create_addr.py", "--mode", "create2", "--deployer", "0x" + "00" * 20, "--salt", "0x" + "00" * 32, "--init-code-hash", "0x" + ich)
    assert j2["address"] == j["address"] and j2["init_code_hash"] == "0x" + ich, j2
    # CREATE 向量：deployer 0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0 nonce 0 → 0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d
    jc = run_json("bc_create_addr.py", "--mode", "create", "--deployer", "0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0", "--nonce", "0")
    assert jc["address_lower"] == "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d", jc
    assert jc["rlp"].startswith("0xc2") or jc["rlp"].startswith("0xd6"), jc["rlp"]
    # nonce 不同地址不同
    jc1 = run_json("bc_create_addr.py", "--mode", "create", "--deployer", "0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0", "--nonce", "1")
    assert jc1["address_lower"] != jc["address_lower"], jc1
    # 错误
    assert run("bc_create_addr.py", "--mode", "create2", "--deployer", "0x1234", "--salt", "0x" + "00" * 32, "--init-code", "0x00")[0] == 2
    assert run("bc_create_addr.py", "--mode", "create2", "--deployer", "0x" + "11" * 20, "--salt", "0x00", "--init-code", "0x00")[0] == 2
    assert run("bc_create_addr.py", "--mode", "create2", "--deployer", "0x" + "11" * 20, "--salt", "0x" + "00" * 32)[0] == 2
    assert run("bc_create_addr.py", "--mode", "create", "--deployer", "0x" + "11" * 20, "--nonce", "-1")[0] == 2


def test_bc_bytecode_scan():
    bc = "0x" + "63a9059cbb" + "14" + "15" + "57" + "7f" + "ab" * 32 + "f4" + "ff" + "00"
    j = run_json("bc_bytecode_scan.py", "--bytecode", bc, "--match", "0xa9059cbb")
    assert j["ok"] and j["length"] == 44 and j["selectors"] == ["0xa9059cbb"], j
    assert j["push32"] == ["0x" + "ab" * 32] and j["match_found"] is True, j
    assert j["dangerous"] == {"DELEGATECALL": 1, "SELFDESTRUCT": 1}, j["dangerous"]
    jm = run_json("bc_bytecode_scan.py", "--bytecode", bc, "--match", "0xdeadbeef")
    assert jm["match_found"] is False, jm
    # 多个 PUSH4 + PUSH1 立即数里的 0xff 不应算 SELFDESTRUCT
    bc2 = "0x" + "63a9059cbb" + "63deadbeef" + "60ff" + "50" + "00"
    j2 = run_json("bc_bytecode_scan.py", "--bytecode", bc2)
    assert j2["selectors"] == ["0xa9059cbb", "0xdeadbeef"] and "SELFDESTRUCT" not in j2["dangerous"], j2
    assert run("bc_bytecode_scan.py", "--bytecode", "0x7f0011")[0] == 2
    assert run("bc_bytecode_scan.py", "--bytecode", "0x123")[0] == 2
    assert run("bc_bytecode_scan.py", "--bytecode", "zz")[0] == 2


def test_bc_event_decode():
    t0 = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    t1 = "00" * 12 + "11" * 20
    t2 = "00" * 12 + "22" * 20
    j = run_json("bc_event_decode.py", "--topics", ",".join([t0, t1, t2]), "--indexed-types", "address,address",
                 "--data", "0x" + word(123), "--data-types", "uint256")
    assert j["ok"] and j["topic0"] == "0x" + t0 and j["indexed"] == ["0x" + "11" * 20, "0x" + "22" * 20] and j["data_values"] == ["123"], j
    # bool + bytes4 indexed、int256 data 为 -1
    j2 = run_json("bc_event_decode.py", "--topics", "0x" + t0 + ",0x" + word(1) + ",0x" + "aabbccdd" + "00" * 28,
                  "--indexed-types", "bool,bytes4", "--data", "0x" + "ff" * 32, "--data-types", "int256")
    assert j2["indexed"] == [True, "0xaabbccdd"] and j2["data_values"] == ["-1"], j2
    # 空 data
    j3 = run_json("bc_event_decode.py", "--topics", "0x" + t0, "--indexed-types", "", "--data", "", "--data-types", "")
    assert j3["indexed"] == [] and j3["data_values"] == [], j3
    # 错误：indexed 个数不匹配 / data 不够 / 非法类型 / topic 长度
    assert run("bc_event_decode.py", "--topics", t0 + "," + t1, "--indexed-types", "")[0] == 2
    assert run("bc_event_decode.py", "--topics", t0, "--data", "0x1234", "--data-types", "uint256")[0] == 2
    assert run("bc_event_decode.py", "--topics", t0, "--data-types", "tuple")[0] == 2
    assert run("bc_event_decode.py", "--topics", "0x1234")[0] == 2


def test_bc_selector_id():
    j = run_json("bc_selector_id.py", "--selector", "0xa9059cbb")
    assert j["ok"] and j["known"] is True and "transfer(address,uint256)" in j["matches"], j
    for sel, sig in [("0x095ea7b3", "approve(address,uint256)"), ("0x70a08231", "balanceOf(address)"),
                     ("0x18160ddd", "totalSupply()"), ("0x23b872dd", "transferFrom(address,address,uint256)"),
                     ("0x6352211e", "ownerOf(uint256)"), ("0x8da5cb5b", "owner()"), ("0xdd62ed3e", "allowance(address,address)")]:
        js = run_json("bc_selector_id.py", "--selector", sel)
        assert sig in js["matches"], (sel, js)
    jc = run_json("bc_selector_id.py", "--calldata", "0xa9059cbb" + "00" * 64)
    assert jc["source"] == "calldata" and jc["selector"] == "0xa9059cbb" and jc["calldata_args_hex"] == "0x" + "00" * 64, jc
    ju = run_json("bc_selector_id.py", "--selector", "0xdeadbeef")
    assert ju["known"] is False and ju["matches"] == [], ju
    jl = run_json("bc_selector_id.py", "--list")
    assert jl["count"] == len(bc_selector_id_db()) and jl["count"] >= 24, jl["count"]
    assert run("bc_selector_id.py", "--selector", "0x1234")[0] == 2
    assert run("bc_selector_id.py", "--calldata", "0x12")[0] == 2
    assert run("bc_selector_id.py")[0] == 2
    assert run("bc_selector_id.py", "--selector", "zzzzzzzz")[0] == 2


def bc_selector_id_db():
    import bc_selector_id
    return bc_selector_id.build_db()


def test_bc_bip39_bip32():
    mnemonic = " ".join(["abandon"] * 11 + ["about"])
    # BIP39 官方向量（passphrase=TREZOR）只校验 seed
    jt = run_json("bc_bip39_bip32.py", "--mnemonic", mnemonic, "--passphrase", "TREZOR", "--path", "m/44'/60'/0'/0/0")
    assert jt["ok"] and jt["seed"] == "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04", jt["seed"]
    assert len(jt["public_key"]) == 66 and jt["public_key"][:2] in ("02", "03") and len(jt["master_chain_code"]) == 64 and len(jt["master_private_key"]) == 64, jt
    # 空 passphrase + 默认路径 m/44'/60'/0'/0/0 → 广为流传的 abandon 助记词以太坊向量
    j = run_json("bc_bip39_bip32.py", "--mnemonic", mnemonic, "--path", "m/44'/60'/0'/0/0")
    assert j["ok"] and j["seed"] == "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4", j["seed"]
    assert j["private_key"] == "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727", j["private_key"]
    assert j["address"].lower() == "0x9858effd232b4033e47d90003d41ec34ecaeda94", j["address"]
    # 默认路径就是 m/44'/60'/0'/0/0；hardened 变体 'h 等价
    jd = run_json("bc_bip39_bip32.py", "--mnemonic", mnemonic)
    assert jd["private_key"] == j["private_key"] and jd["path"] == "m/44'/60'/0'/0/0", jd
    jh = run_json("bc_bip39_bip32.py", "--mnemonic", mnemonic, "--path", "m/44h/60h/0h/0/0")
    assert jh["private_key"] == j["private_key"], jh
    # 不同路径（非 hardened 索引 1）→ 不同私钥
    j2 = run_json("bc_bip39_bip32.py", "--mnemonic", mnemonic, "--path", "m/44'/60'/0'/0/1")
    assert j2["private_key"] != j["private_key"], j2
    # 空 passphrase 与 TREZOR 的种子不同
    assert jt["seed"] != j["seed"], jt
    # 错误：词数 / 路径
    assert run("bc_bip39_bip32.py", "--mnemonic", "abandon about")[0] == 2
    assert run("bc_bip39_bip32.py", "--mnemonic", mnemonic, "--path", "x/1")[0] == 2
    assert run("bc_bip39_bip32.py", "--mnemonic", mnemonic, "--path", "m/abc")[0] == 2


def test_r22_blockchain_help():
    for s in ("bc_abi_encode", "bc_ecdsa_tool", "bc_ecdsa_nonce_reuse", "bc_create_addr",
              "bc_bytecode_scan", "bc_event_decode", "bc_selector_id", "bc_bip39_bip32"):
        code, out, err = run("%s.py" % s, "--help", with_json=False)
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