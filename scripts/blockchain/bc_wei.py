#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bc_wei.py — 以太坊金额单位换算：wei / kwei / mwei / gwei / szabo / finney / ether（十进制精确 + hex）（CTFkit · 区块链原创 · 第 21 轮）

1 ether = 10^18 wei；gas 价格常用 gwei（10^9 wei）。题里给 "1.5 ether" / 21000000000 wei / 0xde0b6b3a7640000：
--value 支持十进制小数或 0x 开头十六进制（按 wei 解释）；--from/--to 选单位；用 Decimal 精确计算，不丢精度。

用法示例：
    python scripts/blockchain/bc_wei.py --value 1.5 --from ether --to wei
    python scripts/blockchain/bc_wei.py --value 21000000000 --from wei --to gwei --json
"""
import argparse
import json
import sys
from decimal import Decimal, localcontext

UNITS = {"wei": 0, "kwei": 3, "mwei": 6, "gwei": 9, "szabo": 12, "finney": 15, "ether": 18}


def fmt_dec(d: Decimal) -> str:
    s = format(d, "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return s or "0"


def main():
    ap = argparse.ArgumentParser(description="以太坊金额单位换算（wei/gwei/ether…；十进制精确 + hex）",
                                 epilog="示例: bc_wei.py --value 1.5 --from ether --to wei --json")
    ap.add_argument("--value", required=True, help="数值（十进制可带小数；0x 开头按 wei 十六进制）")
    ap.add_argument("--from", dest="frm", default="wei", choices=list(UNITS.keys()))
    ap.add_argument("--to", default="ether", choices=list(UNITS.keys()))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    v = a.value.strip()
    with localcontext() as ctx:
        ctx.prec = 80
        if v.lower().startswith("0x"):
            try:
                wei = Decimal(int(v, 16))
            except ValueError:
                return fail("--value 的 hex 非法")
        else:
            try:
                wei = Decimal(v) * (Decimal(10) ** UNITS[a.frm])
            except Exception:
                return fail("--value 不是合法数字")
        if wei < 0:
            return fail("金额不能为负")
        res = wei / (Decimal(10) ** UNITS[a.to])
    exact_int = wei == wei.to_integral_value()
    res_s = fmt_dec(res)
    wei_int = int(wei) if exact_int else None
    log = ["[单位换算] %s %s = %s %s（= %s wei）" % (v, "wei(hex)" if v.lower().startswith("0x") else a.frm, res_s, a.to, fmt_dec(wei))]
    payload = {"ok": True, "input": v, "from": a.frm, "to": a.to, "result": res_s, "wei": fmt_dec(wei),
               "wei_integer": exact_int, "wei_hex": hex(wei_int) if exact_int else None}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())