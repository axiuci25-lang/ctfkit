#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wav_meta.py — WAV/RIFF 块级解析：fmt / data / LIST-INFO 标签 + 追加数据（音频隐写取证）（CTFkit · 取证原创 · 第 20 轮）

WAV 是 RIFF 容器：`RIFF <size> WAVE` 后面跟着一串 `<4字节id><4字节LE长度><内容>` 的块。
常见藏 flag 的位置：LIST/INFO 里的 INAM/ICMT/IART 文本、未知块、data 块之后追加的数据、RIFF 声明长度之外的文件尾巴。
本工具按块遍历并给出 fmt（声道/采样率/位深）、INFO 标签、块清单、文件总长 vs RIFF 声明长的差值。

用法示例：
    python scripts/forensics/wav_meta.py --file chal.wav
    python scripts/forensics/wav_meta.py --file chal.wav --json
"""
import argparse
import json
import os
import struct
import sys

INFO_KEYS = {"IART": "artist", "INAM": "title", "ICMT": "comment", "ICRD": "date", "ISFT": "software",
             "ICOP": "copyright", "IGNR": "genre", "IPRD": "product", "ITRK": "track", "IENG": "engineer"}


def parse_wav(data: bytes):
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise ValueError("不是 RIFF/WAVE 文件")
    riff_size = struct.unpack("<I", data[4:8])[0]
    out = {"riff_size": riff_size, "file_size": len(data), "fmt": None, "chunks": [], "info": {}, "unknown_chunks": []}
    off = 12
    while off + 8 <= len(data):
        cid = data[off:off + 4]
        csize = struct.unpack("<I", data[off + 4:off + 8])[0]
        body = data[off + 8:off + 8 + csize]
        name = cid.decode("latin-1", "replace").strip("\x00")
        out["chunks"].append({"id": name, "size": csize, "offset": off})
        if cid == b"fmt " and len(body) >= 16:
            fmt_tag, ch, sr, br, ba, bits = struct.unpack("<HHIIHH", body[:16])
            out["fmt"] = {"format_tag": fmt_tag, "format": {1: "PCM", 3: "IEEE float", 0xFFFE: "EXTENSIBLE"}.get(fmt_tag, "0x%x" % fmt_tag),
                          "channels": ch, "sample_rate": sr, "byte_rate": br, "block_align": ba, "bits_per_sample": bits}
        elif cid == b"data":
            out["data_size"] = csize
        elif cid == b"LIST" and body[:4] == b"INFO":
            p = 4
            while p + 8 <= len(body):
                sid = body[p:p + 4]
                slen = struct.unpack("<I", body[p + 4:p + 8])[0]
                sval = body[p + 8:p + 8 + slen].rstrip(b"\x00").decode("utf-8", "replace")
                key = INFO_KEYS.get(sid.decode("latin-1", "replace"), sid.decode("latin-1", "replace"))
                out["info"][key] = sval
                p += 8 + slen + (slen & 1)
        elif cid not in (b"fmt ", b"data", b"JUNK", b"PAD ", b"fact", b"cue ", b"smpl"):
            out["unknown_chunks"].append(name)
        off += 8 + csize + (csize & 1)
    declared_end = 8 + riff_size
    out["trailing_bytes"] = max(0, len(data) - declared_end)
    out["tail_hex"] = data[declared_end:declared_end + 48].hex() if out["trailing_bytes"] else ""
    reasons = []
    if out["trailing_bytes"] > 0:
        reasons.append("RIFF 声明长度外还有 %d 字节追加数据" % out["trailing_bytes"])
    if out["unknown_chunks"]:
        reasons.append("存在未知块: %s" % ", ".join(out["unknown_chunks"]))
    if not out["fmt"]:
        reasons.append("没有 fmt 块（文件不完整或被改过）")
    if out["info"]:
        reasons.append("带 INFO 标签: %s" % ", ".join(out["info"].keys()))
    out["suspicious"] = reasons
    return out


def main():
    ap = argparse.ArgumentParser(description="WAV/RIFF 块级解析：fmt / data / LIST-INFO 标签 + 追加数据检查",
                                 epilog="示例: wav_meta.py --file chal.wav --json")
    ap.add_argument("--file", required=True, help="WAV 文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
        r = parse_wav(data)
    except Exception as e:
        return fail("解析失败: %s" % e)
    log = ["[WAV 解析] 文件 %d 字节，RIFF 声明 %d（尾部多出 %d 字节）" % (r["file_size"], r["riff_size"], r["trailing_bytes"])]
    if r["fmt"]:
        f = r["fmt"]
        log.append("  fmt: %s %d 声道 %dHz %dbit（block_align=%d）" % (f["format"], f["channels"], f["sample_rate"], f["bits_per_sample"], f["block_align"]))
    log.append("  块: " + ", ".join("%s(%d)" % (c["id"], c["size"]) for c in r["chunks"][:20]))
    for k, v in r["info"].items():
        log.append("  INFO.%-8s = %s" % (k, v))
    if r["trailing_bytes"]:
        log.append("  [!] 尾部追加 %d 字节，开头 hex: %s" % (r["trailing_bytes"], r["tail_hex"]))
    if r["unknown_chunks"]:
        log.append("  [!] 未知块: %s" % ", ".join(r["unknown_chunks"]))
    payload = {"ok": True}
    payload.update(r)
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())