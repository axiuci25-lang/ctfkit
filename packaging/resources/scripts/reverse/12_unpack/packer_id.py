#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""packer_id.py —— 壳 / 保护识别。

思路：加壳必然留下物理痕迹，一共五类，一次全查：
  1) 节区名：UPX0/UPX1/.aspack/.themida/.vmp0/.petite/.nsp/.enigma；
  2) 节区熵：> 7.2 基本就是压缩或加密（正常代码约 6.0，资源约 7.0）；
  3) 入口点落在哪个节：落在最后一个节、且该节熵很高 = 典型加壳；
  4) 导入表项数：正常程序几十上百个 API，加壳后常常只剩 5~10 个；
  5) 魔数：文件里直接出现 "UPX!" / "MPRESS" / "ASPack" 字样。

示例：
  python packer_id.py sample.exe
  python packer_id.py sample.exe --json out.json
"""
import json
import math
import struct
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


KNOWN = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack",
    ".themida": "Themida", ".winlice": "Themida",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect",
    ".petite": "Petite", ".nsp": "NsPack", ".enigma1": "Enigma",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".packed": "通用壳", ".boom": "The Boomerang",
}


def entropy(buf):
    if not buf:
        return 0.0
    freq = [0] * 256
    for b in buf:
        freq[b] += 1
    n = float(len(buf))
    h = 0.0
    for c in freq:
        if c:
            p = c / n
            h -= p * math.log(p, 2)
    return h


def parse_pe(data):
    if data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack("<I", data[0x3C:0x40])[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    coff = e_lfanew + 4
    nsec = struct.unpack("<H", data[coff + 2:coff + 4])[0]
    opt_size = struct.unpack("<H", data[coff + 16:coff + 18])[0]
    opt = coff + 20
    magic = struct.unpack("<H", data[opt:opt + 2])[0]
    pe64 = magic == 0x20B
    ep = struct.unpack("<I", data[opt + 16:opt + 20])[0]
    imgbase = struct.unpack("<Q" if pe64 else "<I",
                            data[opt + 24:opt + 32] if pe64 else data[opt + 28:opt + 32])[0]
    # 导入目录（数据目录第 1 项）
    dd = opt + (112 if pe64 else 96)
    imp_rva, imp_size = struct.unpack("<II", data[dd + 8:dd + 16])
    secs = []
    so = opt + opt_size
    for i in range(nsec):
        b = data[so + i * 40: so + (i + 1) * 40]
        name = b[:8].rstrip(b"\x00").decode("latin-1")
        vsize, vaddr, rsize, raddr = struct.unpack("<IIII", b[8:24])
        chars = struct.unpack("<I", b[36:40])[0]
        body = data[raddr:raddr + rsize] if rsize else b""
        secs.append({"name": name, "vaddr": vaddr, "vsize": vsize, "raddr": raddr,
                     "rsize": rsize, "entropy": entropy(body), "chars": chars})
    return {"pe64": pe64, "ep": ep, "imgbase": imgbase, "sections": secs,
            "imp_rva": imp_rva, "imp_size": imp_size, "size": len(data)}


def count_imports(data, pe):
    """粗略数导入函数个数（只读导入名字表，够了）。"""
    if not pe["imp_rva"] or pe["imp_rva"] >= pe["size"]:
        return 0
    # RVA -> 文件偏移
    off = None
    for s in pe["sections"]:
        if s["vaddr"] <= pe["imp_rva"] < s["vaddr"] + max(s["vsize"], s["rsize"]):
            off = pe["imp_rva"] - s["vaddr"] + s["raddr"]
            break
    if off is None or off >= pe["size"]:
        return 0
    total = 0
    p = off
    while p + 20 <= pe["size"]:
        desc = data[p:p + 20]
        if desc == b"\x00" * 20:
            break
        orig_thunk = struct.unpack("<I", desc[0:4])[0]
        name_rva = struct.unpack("<I", desc[12:16])[0]
        if orig_thunk:
            q = None
            for s in pe["sections"]:
                if s["vaddr"] <= orig_thunk < s["vaddr"] + max(s["vsize"], s["rsize"]):
                    q = orig_thunk - s["vaddr"] + s["raddr"]
                    break
            if q:
                step = 8 if pe["pe64"] else 4
                k = 0
                while q + step <= pe["size"] and k < 4096:
                    v = struct.unpack("<Q" if pe["pe64"] else "<I", data[q:q + step])[0]
                    if v == 0:
                        break
                    k += 1
                    q += step
                total += k
        elif name_rva == 0:
            break
        p += 20
    return total


def main():
    # 第 24 轮猴子测试修复：--json 既支持 `--json out.json` 写文件，也支持裸 `--json` 把 JSON 打到 stdout（与 manifest 的 check 参数一致）。
    # 开 json 模式时文本解说改走 stderr，stdout 只保留合法 JSON；错误路径输出 {"ok": false} 并退出 2。
    _json_mode = "--json" in sys.argv
    _real_out = sys.stdout
    if _json_mode:
        sys.stdout = sys.stderr
    if len(sys.argv) < 2 or sys.argv[1].startswith("--"):
        if _json_mode:
            _real_out.write(json.dumps({"ok": False, "error": "缺少 PE 文件路径（用法: packer_id.py <PE 文件> [--json out.json]）"}, ensure_ascii=False) + "\n")
            sys.exit(2)
        print("用法: python packer_id.py <PE 文件> [--json out.json]")
        return
    path = sys.argv[1]
    data = open(path, "rb").read()
    pe = parse_pe(data)
    if not pe:
        if _json_mode:
            _real_out.write(json.dumps({"ok": False, "error": "不是 PE 文件（MZ/PE 头不对）"}, ensure_ascii=False) + "\n")
            sys.exit(2)
        print("[!] 不是 PE 文件（MZ/PE 头不对）。ELF 请用 02_peelf/elf_parse.py")
        return

    print("[*] %s  %d 字节  %s" % (path, len(data), "PE32+" if pe["pe64"] else "PE32"))
    print("    镜像基址 0x%x  入口 RVA 0x%x  文件大小/节对齐后 0x%x"
          % (pe["imgbase"], pe["ep"], pe["imgbase"] + pe["ep"]))

    print("\n[节区] %d 个" % len(pe["sections"]))
    print("  %-10s %10s %10s %8s %6s" % ("名称", "虚拟地址", "原始偏移", "原始大小", "熵"))
    for s in pe["sections"]:
        print("  %-10s  0x%08x  0x%08x %8d  %5.2f%s"
              % (s["name"], s["vaddr"], s["raddr"], s["rsize"], s["entropy"],
                 "  <== 高熵" if s["entropy"] > 7.2 else ""))

    hits = []
    for s in pe["sections"]:
        for k, v in KNOWN.items():
            if s["name"].startswith(k):
                hits.append("节区名 %s -> %s" % (s["name"], v))
    for magic, name in [(b"UPX!", "UPX"), (b"MPRESS1", "MPRESS"), (b"ASPack", "ASPack"),
                        (b".themida", "Themida"), (b"VMProtect", "VMProtect")]:
        if data.find(magic) >= 0:
            hits.append("文件内出现魔数 %r -> %s" % (magic, name))

    eps = None
    for s in pe["sections"]:
        if s["vaddr"] <= pe["ep"] < s["vaddr"] + max(s["vsize"], s["rsize"]):
            eps = s
            break
    print("\n[入口点] 属于节 %s（熵 %.2f）" % (eps["name"] if eps else "?", eps["entropy"] if eps else 0))
    last = pe["sections"][-1] if pe["sections"] else None
    if eps and last and eps["name"] == last["name"] and eps["entropy"] > 7.0:
        hits.append("入口点落在最后一节且熵 > 7.0 -> 典型加壳布局")

    imp = count_imports(data, pe)
    print("[导入表] 约 %d 个函数（正常程序几十到几百，极少 = 加壳后只剩 LoadLibrary/GetProcAddress）" % imp)
    if 0 < imp <= 10:
        hits.append("导入函数少于 10 个 -> 疑似加壳/动态解析 API")

    lasts = max((s["raddr"] + s["rsize"] for s in pe["sections"]), default=0)
    if lasts and pe["size"] > lasts + 512:
        print("[覆盖层] 最后一个节之后还有 %d 字节数据（可能是壳的数据/签名/附加内容）"
              % (pe["size"] - lasts))

    print("\n[结论]")
    if hits:
        for h in hits:
            print("  [!] %s" % h)
    else:
        print("  未发现常见加壳特征（节区名正常、熵不高、导入表完整）")
        print("  仍可能是定制壳，下一步看 04_entropy/entropy_map.py 的分块熵图")

    if _json_mode:
        payload = {"ok": True, "file": path, "pe": pe, "imports": imp, "hits": hits}
        i = sys.argv.index("--json")
        rest = sys.argv[i + 1] if i + 1 < len(sys.argv) else ""
        if rest and not rest.startswith("-"):
            json.dump(payload, open(rest, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
            print("\n[+] 结果写入 %s" % rest)
        else:
            _real_out.write(json.dumps(payload, ensure_ascii=False, indent=1) + "\n")


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
