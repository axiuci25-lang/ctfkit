#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_selector_id.py — 4 字节函数选择器识别：常用 ERC/DeFi 签名内置字典，按 selector 或 calldata 前 4 字节查函数名（CTFkit · 区块链 原创 · 第 22 轮）

内置 24 个高频函数签名（transfer/approve/balanceOf/transferFrom/ownerOf/safeTransferFrom/setApprovalForAll/supportsInterface/decimals/symbol/name/allowance/mint/burn/withdraw/deposit/swapExactTokensForTokens/multicall/upgradeTo/upgradeToAndCall/transferOwnership/renounceOwnership/onERC721Received 等），
导入时用纯 Python keccak256 现场算出选择器表。--calldata 给整段 calldata 时取前 4 字节；--selector 直接给 4 字节；--list 列出全表。

用法示例：
    python scripts/blockchain/bc_selector_id.py --selector 0xa9059cbb --json
    python scripts/blockchain/bc_selector_id.py --calldata 0xa9059cbb000000000000000000000000dead --json
    python scripts/blockchain/bc_selector_id.py --list
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bc_keccak import keccak256

SIGNATURES = [
    "transfer(address,uint256)", "approve(address,uint256)", "transferFrom(address,address,uint256)",
    "balanceOf(address)", "totalSupply()", "allowance(address,address)", "decimals()", "symbol()", "name()",
    "ownerOf(uint256)", "owner()", "safeTransferFrom(address,address,uint256)", "setApprovalForAll(address,bool)",
    "isApprovedForAll(address,address)", "mint(address,uint256)", "burn(uint256)", "withdraw(uint256)", "deposit()",
    "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)", "multicall(bytes[])", "upgradeTo(address)",
    "upgradeToAndCall(address,bytes)", "transferOwnership(address)", "renounceOwnership()",
    "onERC721Received(address,address,uint256,bytes)", "supportsInterface(bytes4)", "totalSupply(uint256)",
]


def build_db():
    db = {}
    for sig in SIGNATURES:
        sel = "0x" + keccak256(sig.encode()).hex()[:8]
        db.setdefault(sel, []).append(sig)
    return db


def main():
    ap = argparse.ArgumentParser(description="4 字节函数选择器识别：内置常用签名表（现场 keccak 计算），支持 --selector / --calldata / --list",
                                 epilog="示例: bc_selector_id.py --selector 0xa9059cbb --json")
    ap.add_argument("--selector", default="", help="4 字节选择器（0x + 8 hex）")
    ap.add_argument("--calldata", default="", help="整段 calldata（取前 4 字节）")
    ap.add_argument("--list", action="store_true", help="列出全部内置选择器表")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    db = build_db()
    if a.list:
        rows = [{"selector": k, "signatures": v} for k, v in sorted(db.items())]
        if a.json:
            print(json.dumps({"ok": True, "count": len(rows), "table": rows}, ensure_ascii=False, indent=1))
        else:
            print("[选择器表] 共 %d 条" % len(rows))
            for r in rows:
                print("  %s  %s" % (r["selector"], " / ".join(r["signatures"])))
        return 0
    raw = ""
    src = ""
    if a.selector.strip():
        raw = a.selector.strip().lower()
        src = "selector"
    elif a.calldata.strip():
        raw = a.calldata.strip().lower()
        src = "calldata"
    else:
        return fail("需要 --selector / --calldata / --list 之一")
    if raw.startswith("0x"):
        raw = raw[2:]
    if src == "selector" and len(raw) != 8:
        return fail("selector 必须 4 字节（8 hex）")
    if src == "calldata" and len(raw) < 8:
        return fail("calldata 至少要有 4 字节选择器")
    try:
        bytes.fromhex(raw)
    except ValueError:
        return fail("不是合法 hex")
    sel = "0x" + raw[:8]
    matches = db.get(sel, [])
    out = {"ok": True, "selector": sel, "source": src, "known": bool(matches), "matches": matches,
           "calldata_args_hex": ("0x" + raw[8:]) if src == "calldata" and raw[8:] else None}
    log = ["[选择器] %s → %s" % (sel, " / ".join(matches) if matches else "未知（不在内置 %d 条字典里；可对照 4byte.directory 或字节码里的 PUSH4）" % len(db))]
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())