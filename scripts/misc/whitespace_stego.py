#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""whitespace_stego.py — 空白/零宽字符隐写检测与解码（CTFkit · misc 原创）

支持三种视角：
  * 行尾空白（空格=0 / Tab=1）逐行收集比特并解码字节；
  * 零宽字符（U+200B=0 / U+200C=1 / U+200D 分隔等）解码与统计；
  * report 汇总（行数/可疑行/零宽数量/两种解码结果）；strip 输出清理后的文本。
"""
import argparse
import json
import sys

ZW_MAP = {"\u200b": "0", "\u200c": "1", "\ufeff": "0", "\u2060": "0", "\u180e": "0"}
ZW_ALL = set(ZW_MAP) | {"\u200d", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e"}


def bits_to_bytes(bits):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        out.append(int("".join(bits[i:i + 8]), 2))
    return bytes(out)


def try_decode(bs):
    if not bs:
        return {"bytes": 0, "hex": "", "text": "", "printable_ratio": 0.0}
    pr = sum(1 for x in bs if 32 <= x < 127 or x in (9, 10, 13)) / len(bs)
    txt = bs.decode("utf-8", "replace") if pr > 0.85 else bs.decode("latin1", "replace")
    return {"bytes": len(bs), "hex": bs[:128].hex(), "text": txt[:200], "printable_ratio": round(pr, 3)}


def analyze(text):
    lines = text.splitlines()
    bits_trail = []
    trail_space_lines = 0
    trail_tab_lines = 0
    for line in lines:
        trail = line[len(line.rstrip(" \t")):]
        if trail:
            if " " in trail:
                trail_space_lines += 1
            if "\t" in trail:
                trail_tab_lines += 1
            for ch in trail:
                bits_trail.append("0" if ch == " " else "1")
    zw_bits = []
    zw_count = 0
    zw_other = 0
    for ch in text:
        if ch in ZW_ALL:
            zw_count += 1
            if ch in ZW_MAP:
                zw_bits.append(ZW_MAP[ch])
            else:
                zw_other += 1
    dec_trail = bits_to_bytes(bits_trail)
    dec_zw = bits_to_bytes(zw_bits)
    return {"lines": len(lines), "trailing_whitespace_lines": sum(1 for l in lines if l != l.rstrip(" \t")),
            "space_trailing_lines": trail_space_lines, "tab_trailing_lines": trail_tab_lines,
            "trailing_bits": len(bits_trail), "zero_width_count": zw_count, "zero_width_other": zw_other,
            "zero_width_bits": len(zw_bits),
            "trailing_decoded": try_decode(dec_trail), "zero_width_decoded": try_decode(dec_zw),
            "suspicious": bool((trail_space_lines or trail_tab_lines) and len(bits_trail) >= 8 or zw_count >= 8)}


def main():
    ap = argparse.ArgumentParser(description="空白/零宽字符隐写检测与解码")
    ap.add_argument("--file", help="文本文件")
    ap.add_argument("--text", help="直接传入文本")
    ap.add_argument("--mode", choices=["report", "decode", "strip"], default="report", help="report(默认)/decode/strip")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        if bool(a.file) == (a.text is not None):
            raise ValueError("需要 --file 或 --text（二选一）")
        text = open(a.file, "r", encoding="utf-8", errors="replace").read() if a.file else a.text
    except (ValueError, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)); return 2
    r = analyze(text)
    r.update({"ok": True, "mode": a.mode, "text_chars": len(text)})
    if a.mode == "strip":
        cleaned = "".join(ch for ch in text if ch not in ZW_ALL)
        cleaned = "\n".join(line.rstrip(" \t") for line in cleaned.splitlines()) + ("\n" if text.endswith("\n") else "")
        r["cleaned"] = cleaned
        r["removed_chars"] = len(text) - len(cleaned)
        r["verdict"] = "stripped"
    elif a.mode == "decode":
        r["verdict"] = "decoded" if (r["trailing_decoded"]["bytes"] or r["zero_width_decoded"]["bytes"]) else "empty"
    else:
        r["verdict"] = "suspicious" if r["suspicious"] else "clean"
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("[whitespace_stego] mode=%s 行尾空白行=%d 零宽=%d suspicious=%s verdict=%s" %
              (a.mode, r["trailing_whitespace_lines"], r["zero_width_count"], r["suspicious"], r["verdict"]))
        if a.mode == "strip":
            print(r["cleaned"][:300])
        else:
            for k in ("trailing_decoded", "zero_width_decoded"):
                d = r[k]
                if d["bytes"]:
                    print("  %s: %d bytes %r" % (k, d["bytes"], d["text"][:80]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}, ensure_ascii=False)); sys.exit(2)