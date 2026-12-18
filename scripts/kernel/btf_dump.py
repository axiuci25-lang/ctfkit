#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""btf_dump.py — 解析 vmlinux/模块 .BTF 段：结构体大小与成员偏移（cred / task_struct 等）（CTFkit · 内核 kernel 原创 · 第 17 轮）

现代内核（CONFIG_DEBUG_INFO_BTF=y）在 vmlinux/模块里带 .BTF 段：类型表 + 字符串表。
内核 pwn 常要知道 struct cred 里 uid 在第几字节、task_struct 里 cred 指针偏移多少（直接改 cred 路线）——
本工具解析 BTF 头（magic 0xeb9f）、逐条类型（INT/PTR/ARRAY/STRUCT/UNION/ENUM/TYPEDEF/FUNC/FUNC_PROTO/VAR/DATASEC…），
列出 STRUCT/UNION：名字、size、成员（name / 类型 id / 位偏移 / 字节偏移）；--grep 按结构体名子串过滤。
输入可以是带 .BTF 段的 ELF，也可以是裸 .BTF 文件（开头是 magic 0xeb9f）。

用法示例：
    python scripts/kernel/btf_dump.py --file vmlinux --grep "cred;task_struct"
    python scripts/kernel/btf_dump.py --file vmlinux --json
"""
import argparse
import json
import os
import struct
import sys

KINDS = {0: "UNKN", 1: "INT", 2: "PTR", 3: "ARRAY", 4: "STRUCT", 5: "UNION", 6: "ENUM", 7: "FWD", 8: "TYPEDEF",
         9: "VOLATILE", 10: "CONST", 11: "RESTRICT", 12: "FUNC", 13: "FUNC_PROTO", 14: "VAR", 15: "DATASEC",
         16: "FLOAT", 17: "DECL_TAG", 18: "TYPE_TAG", 19: "ENUM64"}


def cstr(blob: bytes, off: int) -> str:
    if off < 0 or off >= len(blob):
        return ""
    e = blob.find(b"\x00", off)
    return blob[off:e if e >= 0 else len(blob)].decode("utf-8", "replace")


def find_btf(data: bytes):
    """返回 BTF 字节串：裸 BTF 或 ELF 的 .BTF 段。"""
    if data[:2] in (b"\x9f\xeb", b"\xeb\x9f"):
        return data
    if data[:4] != b"\x7fELF":
        raise ValueError("既不是裸 BTF（magic 0xeb9f）也不是 ELF")
    cls, en_b = data[4], data[5]
    en = "<" if en_b == 1 else ">"
    if cls == 2:
        h = struct.unpack(en + "HHIQQQIHHHHHH", data[16:64]); sh_fmt, sz = "IIQQQQIIQQ", 64
    else:
        h = struct.unpack(en + "HHIIIIIHHHHHH", data[16:52]); sh_fmt, sz = "IIIIIIIIII", 40
    shoff, shent, shnum, shstrndx = h[5], h[10], h[11], h[12]
    if shoff == 0 or shnum == 0:
        raise ValueError("ELF 没有段表；可 --file 直接给裸 .BTF")
    if shent:
        sz = shent
    raw = []
    for i in range(shnum):
        off = shoff + i * sz
        if off + sz > len(data):
            break
        raw.append(struct.unpack(en + sh_fmt, data[off:off + sz]))
    strb = b""
    if shstrndx < len(raw):
        r = raw[shstrndx]
        strb = data[r[4]:r[4] + r[5]]
    for r in raw:
        if cstr(strb, r[0]) == ".BTF":
            return data[r[4]:r[4] + r[5]]
    raise ValueError("ELF 里没有 .BTF 段（内核可能未开 CONFIG_DEBUG_INFO_BTF）")


def parse_btf(btf: bytes):
    if len(btf) < 24:
        raise ValueError("BTF 太短")
    magic, version, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack("<HBBIIIII", btf[:24])
    if magic != 0xEB9F:
        raise ValueError("BTF magic 不是 0xeb9f（读到 0x%x）" % magic)
    strs = btf[hdr_len + str_off:hdr_len + str_off + str_len]
    tpos, tend = hdr_len + type_off, hdr_len + type_off + type_len
    types, t = [], tpos
    while t + 12 <= tend:
        name_off, info, size_type = struct.unpack("<III", btf[t:t + 12])
        kind = (info >> 24) & 0x1F
        vlen = info & 0xFFFF
        kflag = (info >> 31) & 1
        extra = 0
        rec = {"kind": KINDS.get(kind, str(kind)), "name": cstr(strs, name_off), "size_or_type": size_type, "vlen": vlen}
        p = t + 12
        if kind == 1:  # INT
            extra = 4
        elif kind == 3:  # ARRAY
            extra = 12
        elif kind in (4, 5):  # STRUCT / UNION
            rec["size"] = size_type
            rec["members"] = []
            for i in range(vlen):
                if p + 12 > len(btf):
                    break
                mn, mt, moff = struct.unpack("<III", btf[p:p + 12]); p += 12
                if kflag:
                    bit_off, bit_size = moff & 0xFFFFFF, moff >> 24
                else:
                    bit_off, bit_size = moff, 0
                rec["members"].append({"name": cstr(strs, mn), "type_id": mt, "bit_offset": bit_off,
                                       "byte_offset": bit_off // 8, "bit_size": bit_size})
            extra = 0
        elif kind == 6:  # ENUM
            extra = vlen * 8
        elif kind == 13:  # FUNC_PROTO
            extra = vlen * 8
        elif kind == 14:  # VAR
            extra = 4
        elif kind == 15:  # DATASEC
            extra = vlen * 12
        elif kind == 17:  # DECL_TAG
            extra = 4
        elif kind == 19:  # ENUM64
            extra = vlen * 12
        if kind in (4, 5):
            t = p
        else:
            t = p + extra
        rec["id"] = len(types) + 1
        types.append(rec)
    return {"version": version, "hdr_len": hdr_len, "type_len": type_len, "str_len": str_len, "types": types}


def main():
    ap = argparse.ArgumentParser(description="解析 .BTF 段：struct/union 大小与成员字节偏移（cred、task_struct 等）",
                                 epilog="示例: btf_dump.py --file vmlinux --grep \"cred;task_struct\" --json")
    ap.add_argument("--file", required=True, help="带 .BTF 的 ELF（vmlinux/模块）或裸 .BTF")
    ap.add_argument("--grep", default="", help="只看名字含这些关键字的 struct/union（分号分隔）")
    ap.add_argument("--max", type=int, default=30, help="最多列几个结构体（默认 30）")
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
        r = parse_btf(find_btf(data))
    except Exception as e:
        return fail("BTF 解析失败: %s" % e)
    kinds = {}
    for x in r["types"]:
        kinds[x["kind"]] = kinds.get(x["kind"], 0) + 1
    kw = [s.strip().lower() for s in a.grep.split(";") if s.strip()]
    structs = [x for x in r["types"] if x["kind"] in ("STRUCT", "UNION") and (not kw or any(k in x["name"].lower() for k in kw))]
    log = ["[BTF] 类型 %d 条 %s | 匹配结构体 %d 个" % (len(r["types"]), {k: v for k, v in sorted(kinds.items(), key=lambda kv: -kv[1])[:6]}, len(structs))]
    for s in structs[:a.max]:
        log.append("  [%s] %s  size=%d  (%d 成员)" % (s["kind"], s["name"] or "(anon)", s.get("size", 0), len(s["members"])))
        for m in s["members"][:16]:
            log.append("      +0x%-4x %-56s byte=%-4d bit=%d%s" % (m["byte_offset"], m["name"] or "(anon)", m["byte_offset"], m["bit_offset"], (" bitsize=%d" % m["bit_size"]) if m["bit_size"] else ""))
    if not structs:
        log.append("  （没匹配到结构体；去掉 --grep 看全部）")
    payload = {"ok": True, "version": r["version"], "type_count": len(r["types"]), "kind_counts": kinds,
               "struct_count": len(structs), "structs": structs[:a.max]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())