#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_merkle.py — Merkle 树根计算与证明校验（Keccak-256，CTFkit · 区块链原创 · 第 21 轮）

白名单/空投题常用 Merkle 树：叶子 = keccak256(数据)，节点 = keccak256(left || right)。
两种约定用 --sorted 区分：默认按位置拼接（偶数索引在左）；--sorted 时每层把两个 32 字节按字典序排序再哈希（OpenZeppelin 风格）。
  --leaves "alice,0x1234"    → 算根（每项：0x 开头按 hex 字节，否则按 UTF-8 文本）
  --leaf "bob" --proof "0x...,0x..." --index 1 [--root 0x...] → 校验证明

用法示例：
    python scripts/blockchain/bc_merkle.py --leaves "alice,bob,carol,dave"
    python scripts/blockchain/bc_merkle.py --leaf bob --index 1 --proof 0x...,0x... --root 0x... --json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bc_keccak import keccak256  # noqa: E402


def to_bytes(s: str) -> bytes:
    s = s.strip()
    if s.lower().startswith("0x"):
        return bytes.fromhex(s[2:])
    return s.encode("utf-8")


def leaf_hash(s: str) -> bytes:
    return keccak256(to_bytes(s))


def node_hash(a: bytes, b: bytes, sorted_pairs: bool) -> bytes:
    if sorted_pairs and b < a:
        a, b = b, a
    return keccak256(a + b)


def build_tree(leaves, sorted_pairs):
    level = [leaf_hash(x) for x in leaves]
    levels = [level]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(node_hash(left, right, sorted_pairs))
        levels.append(nxt)
        level = nxt
    return levels


def proof_for(levels, index, sorted_pairs):
    proof = []
    idx = index
    for lv in levels[:-1]:
        sib = idx ^ 1
        proof.append(lv[sib] if sib < len(lv) else lv[idx])
        idx //= 2
    return proof


def verify(leaf: str, index: int, proof, root: str, sorted_pairs: bool):
    cur = leaf_hash(leaf)
    idx = index
    for sib in proof:
        if sorted_pairs:
            cur = node_hash(cur, sib, True)
        else:
            cur = node_hash(cur, sib, False) if idx % 2 == 0 else node_hash(sib, cur, False)
        idx //= 2
    if not root:
        return cur, None
    return cur, ("0x" + cur.hex()) == root.lower()


def main():
    ap = argparse.ArgumentParser(description="Merkle 根计算 + 证明校验（Keccak-256；默认按位置拼接，--sorted 按字典序排序）",
                                 epilog="示例: bc_merkle.py --leaves \"alice,bob,carol,dave\" --json")
    ap.add_argument("--leaves", default="", help="叶子列表（逗号分隔；0x 开头按 hex，否则 UTF-8）→ 算根")
    ap.add_argument("--leaf", default="", help="校验：叶子数据")
    ap.add_argument("--index", type=int, default=0, help="校验：叶子下标（0 起始）")
    ap.add_argument("--proof", default="", help="校验：兄弟哈希列表（逗号分隔的 0x hex）")
    ap.add_argument("--root", default="", help="校验：期望的根（可选；不给只输出计算出的根）")
    ap.add_argument("--sorted", action="store_true", help="每层先按字典序排序两子节点再哈希（OpenZeppelin 风格）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not a.leaves and not a.leaf:
        return fail("需要 --leaves（算根）或 --leaf + --proof（校验）")
    out, log = {"ok": True}, []
    if a.leaves:
        leaves = [x.strip() for x in a.leaves.split(",") if x.strip()]
        if not leaves:
            return fail("--leaves 为空")
        levels = build_tree(leaves, a.sorted)
        root = "0x" + levels[-1][0].hex()
        out.update({"count": len(leaves), "root": root, "levels": len(levels), "leaf_hashes": ["0x" + h.hex() for h in levels[0]]})
        log.append("[Merkle 根] %d 个叶子，%d 层，root = %s" % (len(leaves), len(levels), root))
        for i, l in enumerate(leaves[:8]):
            log.append("  leaf[%d] %s → %s" % (i, l, out["leaf_hashes"][i]))
        if len(leaves) > 8:
            log.append("  …其余略")
    if a.leaf:
        proof = [bytes.fromhex(p.strip()[2:]) if p.strip().lower().startswith("0x") else bytes.fromhex(p.strip())
                 for p in a.proof.split(",") if p.strip()]
        for p in proof:
            if len(p) != 32:
                return fail("proof 里的兄弟哈希都应是 32 字节")
        cur, valid = verify(a.leaf, max(0, a.index), proof, a.root, a.sorted)
        computed = "0x" + cur.hex()
        out["verify"] = {"leaf": a.leaf, "index": a.index, "proof_len": len(proof), "computed_root": computed,
                         "expected_root": a.root or None, "valid": valid, "sorted": bool(a.sorted)}
        if valid is True:
            log.append("[证明校验] ✅ 有效：leaf=%r index=%d → root %s" % (a.leaf, a.index, computed))
        elif valid is False:
            log.append("[证明校验] ❌ 无效：算出的 root %s != 期望 %s" % (computed, a.root))
        else:
            log.append("[证明校验] 算出的 root = %s（未给 --root，无法判断是否有效）" % computed)
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())