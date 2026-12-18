#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_apk_sign_scheme.py — APK 签名方案判定：v1（META-INF 签名块）/ v2 / v3 / v3.1 / Source Stamp（APK Signing Block）（CTFkit · Mobile 原创 · 第 23 轮）

- v1：zip 里有 META-INF/*.RSA|*.DSA|*.EC（+ .SF/.MF）
- v2+：APK Signing Block 在 Central Directory 之前、文件尾部附近：魔数 "APK Sig Block 42"（16 字节），
  尾部 uint64 size_of_block + 若干 [uint64 len][uint32 id][value] 对 + 开头 uint64 size + 魔数。
  ID：0x7109871a = v2，0xf05368c0 = v3，0x1b93ad61 = v3.1，0x504b4453 = Source Stamp（老版本），0x42726577 = Verity padding。
输出：schemes 列表、v1/v2/v3/v3_1/source_stamp 布尔、block_size、pairs（id/大小）、findings（未签名/仅 v1 等）。

用法示例：
    python scripts/mobile/mob_apk_sign_scheme.py --file app.apk --json
"""
import argparse
import json
import os
import struct
import sys
import zipfile

MAGIC = b"APK Sig Block 42"
IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1", 0x504B4453: "source_stamp_old", 0x6DFF800D: "source_stamp_v2",
       0x42726577: "verity_padding"}


def parse_sig_block(data: bytes):
    idx = data.rfind(MAGIC)
    if idx < 8 or idx + len(MAGIC) > len(data):
        return None
    size_tail = struct.unpack_from("<Q", data, idx - 8)[0]
    total = 8 + size_tail
    start = idx + len(MAGIC) - total
    if start < 0 or struct.unpack_from("<Q", data, start)[0] != size_tail:
        return None
    pairs, p, end = [], start + 8, idx - 8
    while p + 12 <= end:
        ln = struct.unpack_from("<Q", data, p)[0]
        if ln < 4 or p + 8 + ln > end:
            break
        pid = struct.unpack_from("<I", data, p + 8)[0]
        pairs.append({"id": "0x%08x" % pid, "name": IDS.get(pid, "unknown"), "size": ln - 4})
        p += 8 + ln
    return {"block_size": total, "pairs": pairs}


def main():
    ap = argparse.ArgumentParser(description="APK 签名方案判定：v1 / v2 / v3 / v3.1 / Source Stamp（解析 APK Signing Block）",
                                 epilog="示例: mob_apk_sign_scheme.py --file app.apk --json")
    ap.add_argument("--file", required=True, help="APK 文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file)
    if not zipfile.is_zipfile(a.file):
        return fail("不是 zip/APK 文件")
    try:
        with zipfile.ZipFile(a.file) as z:
            names = z.namelist()
        with open(a.file, "rb") as f:
            data = f.read()
    except Exception as e:
        return fail("读取失败: %s" % e)
    v1_files = [n for n in names if n.lower().startswith("meta-inf/") and n.lower().endswith((".rsa", ".dsa", ".ec"))]
    block = parse_sig_block(data)
    pair_names = {p["name"] for p in block["pairs"]} if block else set()
    v1 = bool(v1_files)
    v2 = "v2" in pair_names
    v3 = "v3" in pair_names
    v31 = "v3.1" in pair_names
    stamp = any(n.startswith("source_stamp") for n in pair_names)
    schemes = []
    if v1:
        schemes.append("v1")
    if v2:
        schemes.append("v2")
    if v3:
        schemes.append("v3")
    if v31:
        schemes.append("v3.1")
    findings = []
    if not schemes:
        findings.append("未发现任何签名方案（无 v1 签名文件，也无 APK Signing Block）——可能是未签名调试包或签名块被剥离")
    elif not v2 and not v3:
        findings.append("仅有 v1（JAR）签名：Android 7.0+ 会忽略 v1 改用 v2/v3；v1 单独存在时容易被 Janus 类攻击/篡改 zip 条目")
    if v1 and not (v2 or v3):
        findings.append("v1 与 v2+ 不共存（正常 gradle/apksigner 签名通常 v1+v2 都有，除非 minSdk>=24 只签 v2+）")
    out = {"ok": True, "v1": v1, "v2": v2, "v3": v3, "v3_1": v31, "source_stamp": stamp, "schemes": schemes,
           "v1_files": v1_files, "sig_block": block, "findings": findings}
    log = ["[APK 签名方案] schemes=%s  v1=%s v2=%s v3=%s v3.1=%s source_stamp=%s" % (schemes or "无", v1, v2, v3, v31, stamp)]
    if v1_files:
        log.append("  v1 文件: %s" % ", ".join(v1_files))
    if block:
        log.append("  APK Signing Block: %d 字节，pairs: %s" % (block["block_size"], ", ".join("%s(%d)" % (p["name"], p["size"]) for p in block["pairs"]) or "-"))
    else:
        log.append("  没有 APK Signing Block（无 v2/v3 签名）")
    for f_ in findings:
        log.append("  [风险] " + f_)
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())