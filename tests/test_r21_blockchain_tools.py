#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r21_blockchain_tools.py — 第 21 轮新方向 blockchain 首批 8 个脚本的行为测试：
bc_keccak / bc_rlp / bc_abi_decode / bc_address / bc_tx_decode / bc_storage_layout / bc_merkle / bc_wei。"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
BC = os.path.join(SCRIPTS, "blockchain")
TMP = tempfile.mkdtemp(prefix="ctfkit-r21-bc-")
sys.path.insert(0, BC)


def run(script, *args, with_json=True, timeout=60):
    cmd = [sys.executable, os.path.join(BC, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0):
    code, out, err = run(script, *args)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def keccak(data: bytes) -> bytes:
    import bc_keccak
    return bc_keccak.keccak256(data)


def test_bc_keccak():
    j = run_json("bc_keccak.py", "--text", "")
    assert j["ok"] and j["keccak256"] == "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", j
    j2 = run_json("bc_keccak.py", "--text", "transfer(address,uint256)", "--selector")
    assert j2["selector"] == "0xa9059cbb" and j2["selector_int"] == "0xa9059cbb", j2
    assert j2["keccak256"].startswith("0xa9059cbb2ab09eb219583f4a59a5d062"), j2
    j3 = run_json("bc_keccak.py", "--text", "Transfer(address,address,uint256)")
    assert j3["keccak256"] == "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", j3
    # --hex 字节输入与 --text 等价；selector 不传时为空
    j4 = run_json("bc_keccak.py", "--hex", "0x616263")
    assert j4["keccak256"] == "0x" + keccak(b"abc").hex() and j4["selector"] is None, j4
    assert run("bc_keccak.py")[0] == 2


def test_bc_rlp():
    j = run_json("bc_rlp.py", "--mode", "encode", "--data", '"dog"')
    assert j["hex"] == "0x83646f67" and j["length"] == 4, j
    j2 = run_json("bc_rlp.py", "--mode", "encode", "--data", '["cat","dog"]')
    assert j2["hex"] == "0xc88363617483646f67", j2
    j3 = run_json("bc_rlp.py", "--mode", "encode", "--data", "[]")
    assert j3["hex"] == "0xc0", j3
    # 56 字节长串触发长格式（0xb8 0x38 ...）
    long_s = "Lorem ipsum dolor sit amet, consectetur adipisicing elit"
    j4 = run_json("bc_rlp.py", "--mode", "encode", "--data", json.dumps(long_s))
    assert j4["hex"].startswith("0xb838") and j4["length"] == 2 + len(long_s), j4
    # 解码回来
    jd = run_json("bc_rlp.py", "--mode", "decode", "--hex", j2["hex"])
    assert jd["value"] == ["0x636174", "0x646f67"] and jd["consumed"] == 9 and jd["trailing_bytes"] == 0, jd
    jd2 = run_json("bc_rlp.py", "--mode", "decode", "--hex", "0xc0")
    assert jd2["value"] == [], jd2
    # 0x 前缀字节（二进制）与整数 0 编码为空串/0x80
    j5 = run_json("bc_rlp.py", "--mode", "encode", "--data", '["0xdeadbeef", 0, 1024]')
    assert "deadbeef" in j5["hex"], j5
    assert run("bc_rlp.py", "--mode", "decode", "--hex", "0xb90100")[0] == 2  # 长度越界
    assert run("bc_rlp.py", "--mode", "encode", "--data", "not json")[0] == 2


def abi_word(n: int) -> str:
    return "%064x" % (n % (1 << 256))


def test_bc_abi_decode():
    # transfer(address,uint256)，带 4 字节选择器
    addr = "000000000000000000000000deadbeef00000000000000000000000000000000"
    data = "a9059cbb" + addr + abi_word(10)
    j = run_json("bc_abi_decode.py", "--types", "address,uint256", "--data", "0x" + data)
    assert j["ok"] and j["selector"] == "0xa9059cbb" and j["values"] == ["0xdeadbeef00000000000000000000000000000000", "10"], j
    # string 动态类型：head=offset(0x20) + tail=len(5)+"hello" padded
    raw32 = abi_word(32) + abi_word(5) + b"hello".ljust(32, b"\x00").hex()
    j2 = run_json("bc_abi_decode.py", "--types", "string", "--data", "0x" + raw32)
    assert j2["values"] == ["hello"] and j2["selector"] is None, j2
    # 多个参数：bool + int256(-2) + bytes4 + 动态数组 uint256[] [7, 8]
    head = abi_word(1) + abi_word((1 << 256) - 2) + (bytes.fromhex("deadbeef") + b"\x00" * 28).hex() + abi_word(128)
    tail = abi_word(2) + abi_word(7) + abi_word(8)
    j3 = run_json("bc_abi_decode.py", "--types", "bool,int256,bytes4,uint256[]", "--data", "0x" + head + tail)
    assert j3["values"] == [True, "-2", "0xdeadbeef", ["7", "8"]], j3
    # 静态数组 address[2]
    j4 = run_json("bc_abi_decode.py", "--types", "address[2]", "--data", "0x" + abi_word(0x11) + abi_word(0x22))
    assert j4["values"] == [["0x0000000000000000000000000000000000000011", "0x0000000000000000000000000000000000000022"]], j4
    # 数据越界 / 未知类型要报错 2
    assert run("bc_abi_decode.py", "--types", "string", "--data", "0x" + abi_word(32))[0] == 2
    assert run("bc_abi_decode.py", "--types", "tuple", "--data", "0x" + abi_word(0))[0] == 2


def test_bc_address():
    # EIP-55 官方向量：校验和正确 / 改错大小写 / 全小写视为未校验但 valid
    good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    j = run_json("bc_address.py", "--address", good)
    assert j["valid"] is True and j["mixed_case"] is True and j["checksum_address"] == good, j
    bad = "0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    jb = run_json("bc_address.py", "--address", bad)
    assert jb["valid"] is False and jb["checksum_address"] == good, jb
    jlow = run_json("bc_address.py", "--address", good.lower())
    assert jlow["valid"] is True and jlow["mixed_case"] is False and jlow["checksum_address"] == good, jlow
    # 私钥 1 → 已知地址 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf
    jp = run_json("bc_address.py", "--private-key", "0" * 63 + "1")
    assert jp["address"] == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", jp
    assert jp["address_lower"] == "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf" and len(jp["public_key"]) == 2 + 128, jp
    # 私钥 0 / 非法长度要拒绝
    assert run("bc_address.py", "--private-key", "0" * 64)[0] == 2
    assert run("bc_address.py", "--private-key", "1234")[0] == 2
    assert run("bc_address.py", "--address", "0x123")[0] == 2
    assert run("bc_address.py")[0] == 2


def test_bc_tx_decode():
    import bc_rlp

    def rlp_int(n):
        return b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")

    # legacy 交易：nonce=1, gasPrice=20gwei, gasLimit=21000, to=0xdead..beef, value=1e15, data=空, v=37, r=1, s=2
    to = bytes.fromhex("00112233445566778899aabbccddeeff00112233")
    legacy = bc_rlp.rlp_encode([rlp_int(1), rlp_int(20000000000), rlp_int(21000), to, rlp_int(10 ** 15), b"", rlp_int(37), rlp_int(1), rlp_int(2)])
    j = run_json("bc_tx_decode.py", "--raw", "0x" + legacy.hex())
    assert j["ok"] and j["tx_type"] == "legacy" and j["tx_hash"] == "0x" + keccak(legacy).hex(), j
    f = j["fields"]
    assert f["nonce"]["dec"] == "1" and f["gasPrice"]["dec"] == "20000000000" and f["gasLimit"]["dec"] == "21000", f
    assert f["to"] == "0x" + to.hex() and f["value"]["dec"] == "1000000000000000" and f["data"]["length"] == 0, f
    assert f["v"]["dec"] == "37" and f["r"]["dec"] == "1" and f["s"]["dec"] == "2", f
    # EIP-1559：data 带 4 字节选择器
    data = bytes.fromhex("a9059cbb") + b"\x00" * 64
    eip = b"\x02" + bc_rlp.rlp_encode([rlp_int(1), rlp_int(9), rlp_int(1000000000), rlp_int(30000000000), rlp_int(100000), to, rlp_int(0), data, [], rlp_int(1), rlp_int(5), rlp_int(6)])
    j2 = run_json("bc_tx_decode.py", "--raw", "0x" + eip.hex())
    assert j2["tx_type"] == "eip1559" and j2["fields"]["chainId"]["dec"] == "1" and j2["fields"]["maxFeePerGas"]["dec"] == "30000000000", j2
    assert j2["fields"]["maxPriorityFeePerGas"]["dec"] == "1000000000" and j2["fields"]["yParity"]["dec"] == "1", j2["fields"]
    assert j2["fields"]["data"]["selector"] == "0xa9059cbb" and j2["fields"]["data"]["length"] == 68, j2["fields"]["data"]
    assert j2["fields"]["accessList"] == [], j2["fields"]
    # 字段数不对 / 非 hex 报错
    bad = b"\x02" + bc_rlp.rlp_encode([rlp_int(1), rlp_int(2)])
    assert run("bc_tx_decode.py", "--raw", "0x" + bad.hex())[0] == 2
    assert run("bc_tx_decode.py", "--raw", "zz")[0] == 2


def test_bc_storage_layout():
    v = "uint256 a; address owner; bool paused; uint8 level; mapping(address=>uint256) balance; uint256[] arr"
    j = run_json("bc_storage_layout.py", "--vars", v,
                 "--mapping", "balance=0x0000000000000000000000000000000000001111", "--array", "arr=2")
    assert j["ok"] and j["next_slot"] == 4, j
    by = {x["name"]: x for x in j["vars"]}
    assert by["a"]["slot"] == 0 and by["a"]["offset"] == 0, by["a"]
    assert by["owner"]["slot"] == 1 and by["owner"]["offset"] == 0 and by["owner"]["size"] == 20, by["owner"]
    assert by["paused"]["slot"] == 1 and by["paused"]["offset"] == 20, by["paused"]
    assert by["level"]["slot"] == 1 and by["level"]["offset"] == 21, by["level"]
    assert by["balance"]["slot"] == 2 and by["balance"]["kind"] == "mapping", by["balance"]
    assert by["arr"]["slot"] == 3 and by["arr"]["kind"] == "array_dynamic", by["arr"]
    # mapping 槽 = keccak256(pad32(key) . pad32(2))
    key32 = (0x1111).to_bytes(32, "big")
    expect_map = int.from_bytes(keccak(key32 + (2).to_bytes(32, "big")), "big")
    assert j["mapping_slot"]["slot_hex"] == "0x%064x" % expect_map, j["mapping_slot"]
    # 数组元素槽 = keccak256(pad32(3)) + 2
    base = int.from_bytes(keccak((3).to_bytes(32, "big")), "big")
    assert j["array_slot"]["base_hex"] == "0x%064x" % base, j["array_slot"]
    assert j["array_slot"]["slot_hex"] == "0x%064x" % ((base + 2) % (1 << 256)), j["array_slot"]
    # 打包溢出换槽：3 个 address（20+20>32 → 每 slot 1 个）→ slots 0,1,2
    j2 = run_json("bc_storage_layout.py", "--vars", "address x; address y; address z; uint8 f")
    slots = [(x["name"], x["slot"], x["offset"]) for x in j2["vars"]]
    assert slots == [("x", 0, 0), ("y", 1, 0), ("z", 2, 0), ("f", 2, 20)], slots
    # 错误输入
    assert run("bc_storage_layout.py", "--vars", "address")[0] == 2
    assert run("bc_storage_layout.py", "--vars", "mystery a")[0] == 2
    assert run("bc_storage_layout.py", "--vars", "mapping(uint256=>uint256) m", "--mapping", "m=abc")[0] == 2
    assert run("bc_storage_layout.py", "--vars", "uint256 a", "--array", "a=0")[0] == 2


def hexs(b):
    return "0x" + b.hex()


def test_bc_merkle():
    leaves = ["alice", "bob", "carol", "dave"]
    j = run_json("bc_merkle.py", "--leaves", ",".join(leaves))
    assert j["ok"] and j["count"] == 4 and j["levels"] == 3, j
    lh = [keccak(x.encode()) for x in leaves]
    n01 = keccak(lh[0] + lh[1]); n23 = keccak(lh[2] + lh[3])
    root = keccak(n01 + n23)
    assert j["root"] == hexs(root), (j["root"], hexs(root))
    assert j["leaf_hashes"][0] == hexs(lh[0]), j["leaf_hashes"]
    # 校验 bob(index 1) 的证明：[leaf0, n23]
    jv = run_json("bc_merkle.py", "--leaf", "bob", "--index", "1", "--proof", hexs(lh[0]) + "," + hexs(n23), "--root", hexs(root))
    assert jv["verify"]["valid"] is True and jv["verify"]["computed_root"] == hexs(root), jv["verify"]
    # 改叶子 → 校验失败
    jb = run_json("bc_merkle.py", "--leaf", "eve", "--index", "1", "--proof", hexs(lh[0]) + "," + hexs(n23), "--root", hexs(root))
    assert jb["verify"]["valid"] is False, jb["verify"]
    # 不给 --root → valid=None 但给出 computed_root
    jn = run_json("bc_merkle.py", "--leaf", "bob", "--index", "1", "--proof", hexs(lh[0]) + "," + hexs(n23))
    assert jn["verify"]["valid"] is None and jn["verify"]["computed_root"] == hexs(root), jn["verify"]
    # sorted 模式：node = keccak(sort(a,b))，与位置无关 → index 无关
    js = run_json("bc_merkle.py", "--leaves", "alice,bob", "--sorted")
    s_root = keccak(*sorted([keccak(b"alice"), keccak(b"bob")])) if False else None
    a, b = sorted([keccak(b"alice"), keccak(b"bob")])
    assert js["root"] == hexs(keccak(a + b)), js["root"]
    js2 = run_json("bc_merkle.py", "--leaves", "bob,alice", "--sorted")
    assert js2["root"] == js["root"], (js2["root"], js["root"])  # 顺序无关
    assert run("bc_merkle.py", "--leaf", "bob", "--index", "0", "--proof", "0x1234", "--root", "0x00")[0] == 2
    assert run("bc_merkle.py")[0] == 2


def test_bc_wei():
    j = run_json("bc_wei.py", "--value", "1", "--from", "ether", "--to", "wei")
    assert j["ok"] and j["result"] == "1000000000000000000" and j["wei_hex"] == "0xde0b6b3a7640000" and j["wei_integer"] is True, j
    j2 = run_json("bc_wei.py", "--value", "21000000000", "--from", "wei", "--to", "gwei")
    assert j2["result"] == "21" and j2["wei"] == "21000000000", j2
    j3 = run_json("bc_wei.py", "--value", "1.5", "--from", "ether", "--to", "wei")
    assert j3["result"] == "1500000000000000000", j3
    j4 = run_json("bc_wei.py", "--value", "0xde0b6b3a7640000", "--to", "ether")
    assert j4["result"] == "1" and j4["wei"] == "1000000000000000000", j4
    j5 = run_json("bc_wei.py", "--value", "1", "--from", "gwei", "--to", "ether")
    assert j5["result"] == "0.000000001", j5
    j6 = run_json("bc_wei.py", "--value", "0.0000000001", "--from", "ether", "--to", "wei")
    assert j6["result"] == "100000000" and j6["wei_integer"] is True, j6
    assert run("bc_wei.py", "--value", "abc", "--from", "ether", "--to", "wei")[0] == 2
    assert run("bc_wei.py", "--value", "-1", "--from", "ether", "--to", "wei")[0] == 2
    assert run("bc_wei.py", "--value", "1", "--from", "doge")[0] == 2  # argparse choices 拒绝


def test_r21_blockchain_help():
    for s in ("bc_keccak", "bc_rlp", "bc_abi_decode", "bc_address", "bc_tx_decode", "bc_storage_layout", "bc_merkle", "bc_wei"):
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