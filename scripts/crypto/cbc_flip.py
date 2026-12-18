#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cbc_flip.py — AES-CBC 比特翻转规划器：改密文/IV 某字节让目标明文块指定位置变成想要的字节（CTFkit · 密码学原创 · 第 20 轮）

CBC 解密 P_i = D(C_i) XOR C_{i-1}：翻转 C_{i-1} 的某个字节 Δ，P_i 对应字节就 XOR Δ（其它字节不变，但前一整块会变乱码）。
所以「把 admin=0 改成 admin=1」只要算出 Δ = known XOR want，异或进上一块对应字节即可；目标是第一块时异或的是 IV。
本工具不做完整 AES：只按你的密文/块号/偏移算出修改后的 ciphertext（或 IV）十六进制，并把会变乱码的那块标出来。

用法示例：
    python scripts/crypto/cbc_flip.py --cipher 00112233...（32 字节 hex）--block-index 1 --offset 4 --known a --want b
    python scripts/crypto/cbc_flip.py --cipher <hex> --block-index 0 --offset 0 --known '{"' --want '["' --json
"""
import argparse
import json
import sys


def parse_byte(s: str, what: str):
    t = s.strip()
    try:
        if t.lower().startswith("0x"):
            return int(t, 16) & 0xFF
        if len(t) == 1:
            return ord(t)
        if len(t) == 2:
            return int(t, 16)
        raw = t.encode("utf-8")
        if len(raw) == 1:
            return raw[0]
    except ValueError:
        pass
    raise ValueError("%s 要是一个字符（如 a）、两位 hex（如 61）或 0xNN，收到: %r" % (what, s))


def main():
    ap = argparse.ArgumentParser(description="AES-CBC 比特翻转规划：算 Δ=known XOR want，改 IV(C0) 或上一密文块对应字节",
                                 epilog="示例: cbc_flip.py --cipher <hex> --block-index 1 --offset 4 --known a --want b --json")
    ap.add_argument("--cipher", required=True, help="密文十六进制（长度是 16 的倍数）")
    ap.add_argument("--block-index", type=int, required=True, help="要改写的明文是第几块（0 起始；0 表示改 IV）")
    ap.add_argument("--offset", type=int, required=True, help="块内字节偏移 0..15")
    ap.add_argument("--known", required=True, help="该位置已知的明文字符（如 a / 0x61）")
    ap.add_argument("--want", required=True, help="该位置想变成的字符（如 b / 0x62）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    try:
        ct = bytes.fromhex(a.cipher.replace(" ", ""))
    except ValueError:
        return fail("--cipher 不是合法十六进制")
    if not ct or len(ct) % 16 != 0:
        return fail("密文长度要是 16 的倍数（AES 块大小 16 字节）")
    if a.block_index < 0 or not (0 <= a.offset < 16):
        return fail("--block-index 要 >= 0，--offset 要在 0..15")
    try:
        known, want = parse_byte(a.known, "--known"), parse_byte(a.want, "--want")
    except ValueError as e:
        return fail(str(e))
    delta = known ^ want
    parts = [{"index": i, "hex": ct[i * 16:(i + 1) * 16].hex()} for i in range(len(ct) // 16)]
    if a.block_index == 0:
        target_kind = "IV"
        msg = "目标是第 0 块明文：翻转发生在 IV 的 [%d] 字节（CBC 第一块 P0 = D(C0) XOR IV），后台只需要把 IV 对应字节 XOR 0x%02x" % (a.offset, delta)
        new_block = bytes([ct[a.offset] ^ delta])  # 没有显式 IV 时把 C0 前的 IV 视为独立输入；这里约定「改 IV」时输出的是把 CT 首块当 IV 的示意
        modified = None
        log = ["[CBC 比特翻转] 目标=第 0 块 明文（需要改 IV） offset=%d  known=0x%02x want=0x%02x Δ=0x%02x" % (a.offset, known, want, delta)]
        log.append("  修改：IV[%d] ^= 0x%02x" % (a.offset, delta))
        payload = {"ok": True, "target": "iv", "delta": "0x%02x" % delta, "iv_offset": a.offset, "blocks": parts}
    else:
        victim_ct_block = a.block_index - 1
        if victim_ct_block >= len(ct) // 16:
            return fail("block-index=%d 超出密文块数 %d" % (a.block_index, len(ct) // 16))
        off = victim_ct_block * 16 + a.offset
        mod = bytearray(ct)
        mod[off] ^= delta
        garble = a.block_index - 1
        log = ["[CBC 比特翻转] 目标=明文第 %d 块 offset=%d known=0x%02x want=0x%02x Δ=0x%02x" % (a.block_index, a.offset, known, want, delta)]
        log.append("  修改：C%d[%d] ^= 0x%02x（密文总偏移 0x%x）" % (victim_ct_block, a.offset, delta, off))
        log.append("  代价：明文第 %d 块会变成乱码（若它正好是可控前缀就无所谓）" % garble)
        log.append("  新密文: " + mod.hex())
        payload = {"ok": True, "target": "ciphertext", "delta": "0x%02x" % delta, "modified_block": victim_ct_block,
                   "byte_offset_in_ciphertext": off, "garbled_block": garble, "modified_ciphertext": mod.hex()}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())