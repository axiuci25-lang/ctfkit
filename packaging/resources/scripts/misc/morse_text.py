#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""morse_text.py — 文本摩斯电码编/解码（点划分隔、斜杠分词，自动判断方向）（CTFkit · Misc 原创 · 第 20 轮）

经典文本摩斯：字母间空格、单词间 ` / `；字母表 A-Z 0-9 及常见标点。
--mode auto 时：输入只含 . - / 空格且确实有两种符号 → 当作解码；否则当作编码。
解码遇到不认识的码字不会爆，收进 unknown 列表里。

用法示例：
    python scripts/misc/morse_text.py --text "SOS HI"
    python scripts/misc/morse_text.py --text "... --- ... / .... .." --json
"""
import argparse
import json
import sys

MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.", "G": "--.", "H": "....", "I": "..",
    "J": ".---", "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--", "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-", "5": ".....", "6": "-....",
    "7": "--...", "8": "---..", "9": "----.", ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.",
    "!": "-.-.--", "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...", ";": "-.-.-.",
    "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-", '"': ".-..-.", "$": "...-..-", "@": ".--.-.",
}
REV = {v: k for k, v in MORSE.items()}


def encode(text: str):
    out_words = []
    for word in text.upper().split():
        codes = []
        for ch in word:
            if ch in MORSE:
                codes.append(MORSE[ch])
        if codes:
            out_words.append(" ".join(codes))
    return " / ".join(out_words)


def decode(text: str):
    res, unknown = [], []
    # 兼容：斜杠作字母分隔（无空格写法，如 ".../---/..."）或单词分隔（有空格的常规写法）
    has_space = " " in text.strip()
    words = text.strip().split("/")
    for w in words:
        w = w.strip()
        if not w:
            continue
        tokens = w.split() if has_space else [t for t in w.split("/") if t]
        letters = []
        for t in tokens:
            t = t.strip()
            if not t:
                continue
            if t in REV:
                letters.append(REV[t])
            else:
                unknown.append(t)
                letters.append("?")
        res.append("".join(letters))
    return " ".join(res), unknown


def main():
    ap = argparse.ArgumentParser(description="文本摩斯电码编/解码（自动判断方向；字母空格分隔、单词 / 分隔）",
                                 epilog="示例: morse_text.py --text \"... --- ...\" --json")
    ap.add_argument("--text", required=True, help="明文（编码）或摩斯串（解码）")
    ap.add_argument("--mode", default="auto", choices=["auto", "encode", "decode"])
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    text = a.text.strip()
    if not text:
        return fail("--text 为空")
    mode = a.mode
    if mode == "auto":
        core = text.replace(" ", "").replace("/", "").replace("\n", "").replace("\t", "")
        if core and set(core) <= set(".-") and ("." in core and "-" in core):
            mode = "decode"
        elif core and set(core) <= set(".-"):
            mode = "decode" if len(text.split()) > 1 or "/" in text else "encode"
        else:
            mode = "encode"
    unknown = []
    if mode == "encode":
        result = encode(text)
        if not result:
            return fail("没有可编码的字符（只支持 A-Z 0-9 与常见标点）")
    else:
        result, unknown = decode(text)
    log = ["[摩斯 %s] %s" % ("编码" if mode == "encode" else "解码", result)]
    if unknown:
        log.append("  [!] 不认识的码字: %s" % ", ".join(unknown))
    payload = {"ok": True, "mode": mode, "result": result, "unknown": unknown}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())