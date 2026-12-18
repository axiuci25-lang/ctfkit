#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""archive_check.py — 归档文件结构体检：zip/gzip/tar/rar/7z/xz，找损坏、加密、前后附加数据（CTFkit · 取证原创 · 第 14 轮）

不真正解压全部内容，只做结构检查：
  - zip：成员列表、testzip 找坏成员、加密标志、注释、zip 前面/后面是否粘了别的数据（CTF 常见：图种 / 末尾追加 hint）
  - gzip：头里原始文件名、mtime、能否解压、解压后大小；tar：成员数与前几个名字
  - rar/7z/xz/bz2：魔数与版本/加密线索
CTF 里常考的「压缩包损坏/需要修复」题，先用它看清是哪一层出了问题。

用法示例：
    python scripts/forensics/archive_check.py --file challenge.zip
    python scripts/forensics/archive_check.py --file attach.gz --json
"""
import argparse
import gzip
import io
import json
import os
import struct
import sys
import zipfile

MAGICS = [(b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip-empty"), (b"\x1f\x8b", "gzip"), (b"Rar!\x1a\x07", "rar"),
          (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\xfd7zXZ\x00", "xz"), (b"BZh", "bz2")]


def check_zip(data: bytes):
    issues, details = [], {}
    prefix = data.find(b"PK\x03\x04")
    if prefix > 0:
        prefix = 0
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception as e:
        return {"ok": False, "kind": "zip", "issues": ["zip 打不开: %s" % e], "details": {}}
    infos = zf.infolist()
    details["members"] = [{"name": i.filename, "size": i.file_size, "csize": i.compress_size,
                           "encrypted": bool(i.flag_bits & 1), "crc": "%08x" % i.CRC} for i in infos[:50]]
    details["member_count"] = len(infos)
    details["comment"] = zf.comment.decode("utf-8", "replace")
    enc = [i.filename for i in infos if i.flag_bits & 1]
    if enc:
        issues.append("有 %d 个成员带加密标志（需密码；zip 传统加密可被 pkcrack 明文攻击）: %s" % (len(enc), enc[:5]))
    bad = zf.testzip()
    if bad:
        issues.append("CRC 校验失败成员: %s（数据损坏或伪加密）" % bad)
    # 末尾附加数据 / EOCD 检查
    pos = data.rfind(b"PK\x05\x06")
    if pos < 0:
        issues.append("找不到 EOCD（PK\\x05\\x06）——中央目录被截断或文件被裁剪")
    else:
        clen = struct.unpack("<H", data[pos + 20:pos + 22])[0]
        end = pos + 22 + clen
        details["eocd_end"] = end
        if len(data) > end:
            tail = data[end:]
            details["trailing_bytes"] = len(tail)
            preview = "".join(chr(c) if 32 <= c < 127 else "." for c in tail[:80])
            issues.append("zip 结束后还粘着 %d 字节（图种/追加提示/隐藏文件？）:%r" % (len(tail), preview))
        first_local = data.find(b"PK\x03\x04")
        if first_local > 0 and pos >= 0:
            details["prefix_bytes"] = first_local
            issues.append("zip 数据前有 %d 字节前缀（自解压壳/拼接文件）" % first_local)
    return {"ok": True, "kind": "zip", "issues": issues, "details": details}


def check_tar(data: bytes):
    import tarfile
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data))
        names = tf.getnames()
        return {"ok": True, "kind": "tar", "issues": [], "details": {"member_count": len(names), "members": names[:50]}}
    except Exception as e:
        return {"ok": False, "kind": "tar", "issues": ["tar 解析失败: %s" % e], "details": {}}


def check_gzip(data: bytes):
    issues, details = [], {}
    if len(data) < 10:
        return {"ok": False, "kind": "gzip", "issues": ["gzip 头不足 10 字节"], "details": {}}
    flg, mtime, xfl, os_ = data[3], struct.unpack("<I", data[4:8])[0], data[8], data[9]
    details.update({"flags": flg, "mtime": mtime, "os": os_})
    off = 10
    if flg & 4:  # FEXTRA
        xl = struct.unpack("<H", data[off:off + 2])[0]; off += 2 + xl
    if flg & 8:  # FNAME
        end = data.find(b"\x00", off)
        details["original_name"] = data[off:end].decode("latin-1", "replace")
        off = end + 1
    if flg & 16:  # FCOMMENT
        end = data.find(b"\x00", off)
        details["comment"] = data[off:end].decode("latin-1", "replace")
        off = end + 1
    try:
        out = gzip.decompress(data)
        details["decompressed_bytes"] = len(out)
        details["crc_ok"] = True
    except Exception as e:
        issues.append("解压失败（尾部被截断/CRC 错/非 gzip 流）: %s" % e)
    return {"ok": True, "kind": "gzip", "issues": issues, "details": details}


def main():
    ap = argparse.ArgumentParser(description="归档文件结构体检：zip/gzip/tar/rar/7z/xz（损坏、加密、前后附加数据）",
                                 epilog="示例: archive_check.py --file challenge.zip --json")
    ap.add_argument("--file", required=True, help="归档文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1, payload=None):
        p = payload or {"ok": False, "error": msg}
        print(json.dumps(p, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
    except Exception as e:
        return fail("读取失败: %s" % e)
    kind = None
    for mg, k in MAGICS:
        if data.startswith(mg):
            kind = k
            break
    if kind is None and b"PK\x03\x04" in data and b"PK\x05\x06" in data:
        kind = "zip"  # zip 前面被拼了别的东西（自解压壳/图种）也能认出来，交给 check_zip 报 prefix
    if kind is None:
        import tarfile
        try:
            if tarfile.is_tarfile(a.file):
                kind = "tar"
        except Exception:
            pass
    if kind is None:
        return fail("未识别的归档类型（魔数: %s）" % data[:8].hex())
    if kind in ("zip", "zip-empty"):
        res = check_zip(data)
        res["kind"] = "zip"
    elif kind == "gzip":
        res = check_gzip(data)
    elif kind == "tar":
        res = check_tar(data)
    elif kind == "rar":
        ver = 5 if data[6:8] == b"\x01\x00" else 4
        res = {"ok": True, "kind": "rar", "issues": [], "details": {"rar_version": ver, "size": len(data)}}
    elif kind == "7z":
        res = {"ok": True, "kind": "7z", "issues": [], "details": {"size": len(data), "note": "7z 头；若内容加密需先看头标志（本工具不解析 7z 头加密位）"}}
    elif kind == "xz":
        res = {"ok": True, "kind": "xz", "issues": [], "details": {"size": len(data)}}
    else:
        res = {"ok": True, "kind": "bz2", "issues": [], "details": {"size": len(data)}}
    res["size"] = len(data)
    log = ["[归档体检] %s | 类型=%s | %d 字节" % (os.path.basename(a.file), res["kind"], len(data))]
    for k, v in res.get("details", {}).items():
        if k == "members" and isinstance(v, list):
            log.append("  成员(%d 个): %s" % (len(v), ", ".join((m["name"] if isinstance(m, dict) else str(m)) for m in v[:10])))
        else:
            log.append("  %s: %s" % (k, v))
    for i in res.get("issues", []):
        log.append("  [!] %s" % i)
    if not res.get("issues"):
        log.append("  [OK] 没发现明显结构问题")
    out = res if res.get("ok") else dict(res, error="；".join(res.get("issues", [])) or "检查失败")
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())