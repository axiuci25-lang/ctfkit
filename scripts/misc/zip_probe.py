#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""zip_probe.py — ZIP 压缩包探测（CTFkit · Misc 首批 5 个原创示范之一）

功能：
  * 列出每个条目的名称 / 压缩方式 / 大小 / CRC / 加密标志；
  * 对比「本地文件头加密位」与「中央目录加密位」→ 识别伪加密（只改了其中一处的加密位）；
  * 逐个读取条目校验 CRC（读不出来的加密条目会标出来）。

用法示例：
    python scripts/misc/zip_probe.py --file challenge.zip
    python scripts/misc/zip_probe.py --file fake_enc.zip --json
"""
import argparse
import json
import os
import struct
import sys
import zipfile

METHODS = {0: "stored(0)", 8: "deflate(8)", 12: "bzip2(12)", 14: "lzma(14)", 93: "zstd(93)", 99: "AES(99)"}


def local_header_flag(data: bytes, offset: int):
    """读本地文件头（PK\\x03\\x04）的通用位标志；返回 (flag, method) 或 None。"""
    if offset < 0 or offset + 30 > len(data):
        return None
    sig, _ver, flag, method = struct.unpack("<4sHHH", data[offset:offset + 10])
    if sig != b"PK\x03\x04":
        return None
    return flag, method


def main():
    ap = argparse.ArgumentParser(description="ZIP 压缩包探测：伪加密（本地头/中央目录加密位不一致）+ CRC 校验",
                                 epilog="示例: zip_probe.py --file challenge.zip")
    ap.add_argument("--file", required=True, help="ZIP 文件路径")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if not os.path.isfile(a.file):
        print("[!] 文件不存在: %s" % a.file, file=sys.stderr)
        return 2
    data = open(a.file, "rb").read()
    lines = ["[文件] %s（%d 字节）" % (os.path.basename(a.file), len(data))]
    payload = {"ok": True, "file": a.file, "entries": [], "pseudo_encrypted": [], "bad_crc": [], "encrypted": []}
    try:
        zf = zipfile.ZipFile(a.file)
    except zipfile.BadZipFile as ex:
        print("[!] 不是有效的 ZIP: %s" % ex, file=sys.stderr)
        return 2

    with zf:
        infos = zf.infolist()
        lines.append("[条目] 共 %d 个：" % len(infos))
        for info in infos:
            lh = local_header_flag(data, info.header_offset)
            cd_enc = bool(info.flag_bits & 0x1)
            lh_enc = bool(lh[0] & 1) if lh else None
            # 伪加密：本地头加密位=1 而中央目录加密位=0（或反过来）
            pseudo = (lh_enc is True and not cd_enc) or (lh_enc is False and cd_enc)
            status = "ok"
            note = ""
            if pseudo:
                status = "pseudo-encrypted"
                where = "本地头=1 / 中央目录=0" if lh_enc else "本地头=0 / 中央目录=1"
                note = "伪加密（%s）—— 把对应加密位改回 0（或直接用工具修）就能解压" % where
                payload["pseudo_encrypted"].append(info.filename)
            elif cd_enc and lh_enc:
                # 真加密：尝试读一下看是否真有密码（有的伪加密两处都是 1 但没有加密数据）
                try:
                    zf.read(info)
                    status = "flag-only-encrypted"
                    note = "两处加密位都是 1，但数据能直接读出来 → 也是伪加密（只置了标志位）"
                    payload["pseudo_encrypted"].append(info.filename)
                except RuntimeError:
                    status = "encrypted"
                    note = "真加密（需要密码）"
                    payload["encrypted"].append(info.filename)
                except Exception as ex:
                    status = "read-error"
                    note = "读取失败：%s" % (ex.__class__.__name__)
            else:
                try:
                    content = zf.read(info)
                    if len(content) == info.file_size:
                        status = "ok"
                    else:
                        status = "size-mismatch"
                        note = "解出 %d 字节 ≠ 登记 %d 字节" % (len(content), info.file_size)
                except zipfile.BadZipFile as ex:
                    status = "bad-crc"
                    note = "CRC 校验失败（条目内容被改过？%s）" % str(ex)[:60]
                    payload["bad_crc"].append(info.filename)
                except Exception as ex:
                    status = "read-error"
                    note = "读取失败：%s" % (ex.__class__.__name__,)

            lines.append("  %-28s %-8s size=%-7d csize=%-7d flag=0x%04x %s" % (
                info.filename, METHODS.get(info.compress_type, str(info.compress_type)),
                info.file_size, info.compress_size, info.flag_bits, "★ " + note if note else ""))
            payload["entries"].append({
                "name": info.filename, "size": info.file_size, "compress_size": info.compress_size,
                "method": info.compress_type, "flag_bits": info.flag_bits, "crc": "%08x" % (info.CRC & 0xFFFFFFFF),
                "local_flag": lh[0] if lh else None, "pseudo": pseudo, "status": status, "note": note,
            })

    lines.append("[结论]")
    if payload["pseudo_encrypted"]:
        lines.append("  发现伪加密条目：%s（改加密位即可解，不需要密码）" % ", ".join(payload["pseudo_encrypted"]))
    if payload["encrypted"]:
        lines.append("  真加密条目：%s（需要密码；可先试 zip_probe --json 看注释/名称线索）" % ", ".join(payload["encrypted"]))
    if payload["bad_crc"]:
        lines.append("  CRC 错误条目：%s（CRC 对不上 → 内容被改过；也可能是故意改 CRC 藏线索）" % ", ".join(payload["bad_crc"]))
    if not (payload["pseudo_encrypted"] or payload["encrypted"] or payload["bad_crc"]):
        lines.append("  常规 ZIP：无伪加密、无真加密、CRC 全部通过")
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())