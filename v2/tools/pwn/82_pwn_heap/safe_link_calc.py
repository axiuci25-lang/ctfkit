#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""safe_link_calc.py — glibc safe-linking fd 编码/解码计算（beta3）。

safe-linking（glibc ≥2.32）：PROTECT_PTR(pos, ptr) = (pos >> 12) ^ ptr
  pos = 存放 next 指针的位置地址（fd 字段地址，通常为 chunk user data 起始 = chunk 头 + 0x10）
  ptr = 要指向的地址（目标 chunk / 任意地址）
  --mode encode：encoded = target ^ (addr >> 12)
  --mode decode：decoded = value ^ (addr >> 12)
--safe-linking off 时编码/解码均原样返回（低版本 glibc）。
"""
from __future__ import annotations

import argparse
import json
import sys


def _int(s):
    if s is None:
        raise ValueError("缺少数值")
    t = str(s).strip().replace("_", "")
    return int(t, 0)


def calc(mode, addr, target=None, value=None, safe_linking=True, bits=64):
    addr_i = _int(addr)
    if addr_i < 0:
        raise ValueError("addr 不能为负")
    mask = (1 << bits) - 1
    shifted = (addr_i >> 12) & mask
    if mode == "encode":
        if target is None:
            raise ValueError("encode 需要 --target（目标地址）")
        t = _int(target) & mask
        if safe_linking:
            res = (t ^ shifted) & mask
            detail = "encoded = target ^ (addr >> 12) = %#x ^ %#x" % (t, shifted)
        else:
            res = t
            detail = "safe-linking 关闭：encoded = target"
        return {"ok": True, "mode": mode, "bits": bits, "safe_linking": safe_linking,
                "addr": hex(addr_i), "addr_shifted": hex(shifted), "target": hex(t),
                "encoded": hex(res), "value": hex(res), "formula": detail}
    if mode == "decode":
        if value is None:
            raise ValueError("decode 需要 --value（已编码的 fd 值）")
        v = _int(value) & mask
        if safe_linking:
            res = (v ^ shifted) & mask
            detail = "decoded = value ^ (addr >> 12) = %#x ^ %#x" % (v, shifted)
        else:
            res = v
            detail = "safe-linking 关闭：decoded = value"
        return {"ok": True, "mode": mode, "bits": bits, "safe_linking": safe_linking,
                "addr": hex(addr_i), "addr_shifted": hex(shifted), "value": hex(v),
                "decoded": hex(res), "target": hex(res), "formula": detail}
    raise ValueError("mode 必须是 encode 或 decode")


def main():
    ap = argparse.ArgumentParser(description="glibc safe-linking fd 编码/解码（target ^ (addr >> 12)）")
    ap.add_argument("--mode", default="encode", help="encode 或 decode（默认 encode）")
    ap.add_argument("--addr", default="", help="fd 字段地址 / chunk 存储位置地址，如 0x5555555592a0（支持 hex/十进制）")
    ap.add_argument("--target", default="", help="encode 时的目标地址（如 __free_hook）")
    ap.add_argument("--value", default="", help="decode 时已编码的 fd 值")
    ap.add_argument("--safe-linking", default="on", help="on/off（默认 on；低版本 glibc 用 off）")
    ap.add_argument("--bits", type=int, default=64, help="指针位宽 64/32（默认 64）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    sl_raw = str(a.safe_linking).strip().lower()
    if sl_raw in ("on", "true", "1", "yes", "开"):
        sl = True
    elif sl_raw in ("off", "false", "0", "no", "关"):
        sl = False
    else:
        msg = "safe-linking 只能是 on/off（收到 %r）" % a.safe_linking
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        res = calc(a.mode.strip().lower(), a.addr, a.target if a.target != "" else None,
                   a.value if a.value != "" else None, sl, 32 if a.bits == 32 else 64)
    except Exception as e:  # noqa: BLE001
        msg = str(e)
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
        return 0
    if res["mode"] == "encode":
        print("[safe-linking] encode: %s = %s" % (res["encoded"], res["formula"]))
    else:
        print("[safe-linking] decode: %s = %s" % (res["decoded"], res["formula"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
