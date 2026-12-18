#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_backup_ab.py — Android adb backup (.ab) 解析：头信息 + 解压 tar + 应用包名 / 文件清单 / 可疑文件（CTFkit · Mobile 原创 · 第 22 轮）

`adb backup -f backup.ab -apk com.example.app` 生成的文件格式：
  "ANDROID BACKUP" \\n <version> \\n <compressed: 0/1> \\n <encrypted: none|AES-256> \\n 之后是（压缩的）tar 流。
本工具读头；未加密时按需 zlib 解压，再用 tarfile 列出所有条目（apps/<包名>/f/... 私有数据、shared/ 等），
按包名归组，标出含 flag/key/secret/.db/.sqlite/shared_prefs 的可疑条目。加密备份不支持（提示用密码解密后再解）。

用法示例：
    python scripts/mobile/mob_backup_ab.py --file backup.ab
    python scripts/mobile/mob_backup_ab.py --file backup.ab --grep flag --json
"""
import argparse
import io
import json
import os
import re
import sys
import tarfile
import zlib

SUS = re.compile(r"flag|secret|password|token|\.db$|\.sqlite3?$|shared_prefs|key", re.I)


def main():
    ap = argparse.ArgumentParser(description="解析 Android adb backup (.ab)：头信息 + zlib 解压 tar + 包名 / 文件清单 / 可疑条目",
                                 epilog="示例: mob_backup_ab.py --file backup.ab --json")
    ap.add_argument("--file", required=True, help=".ab 备份文件")
    ap.add_argument("--grep", default="", help="只看路径包含该关键词（不区分大小写）的条目")
    ap.add_argument("--max", type=int, default=300, help="最多列出多少条（默认 300）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    with open(a.file, "rb") as f:
        raw = f.read()
    lines = raw.split(b"\n", 4)
    if len(lines) < 5 or lines[0] != b"ANDROID BACKUP":
        return fail("不是 Android Backup 文件（首行应为 ANDROID BACKUP）")
    try:
        version, compressed, encrypted = int(lines[1]), lines[2] == b"1", lines[3].decode("latin-1", "replace")
    except ValueError:
        return fail("备份头解析失败")
    if encrypted.lower() != "none":
        return fail("备份已加密（%s）：本工具不支持解密，请先用密码/工具解密后再解 tar" % encrypted)
    payload = lines[4]
    if compressed:
        try:
            payload = zlib.decompress(payload)
        except zlib.error as e:
            return fail("zlib 解压失败: %s" % e)
    try:
        tf = tarfile.open(fileobj=io.BytesIO(payload), mode="r:")
        members = tf.getmembers()
    except tarfile.TarError as e:
        return fail("tar 解析失败: %s" % e)
    grep = a.grep.strip().lower()
    entries, pkgs, sus = [], set(), []
    for m in members:
        name = m.name.rstrip("/")
        if not name:
            continue
        mm = re.match(r"^(?:apps|shared/\d+)/([^/.][^/]*)/", name) if m.isdir() or True else None
        if name.startswith("apps/"):
            parts = name.split("/")
            if len(parts) >= 2 and parts[1]:
                pkgs.add(parts[1])
        if SUS.search(name) or m.isfile() and m.size > 0 and ("flag" in name.lower()):
            sus.append({"name": name, "size": m.size})
        if not grep or grep in name.lower():
            entries.append({"name": name, "size": m.size, "dir": m.isdir(), "type": "file" if m.isfile() else ("dir" if m.isdir() else "other")})
    log = ["[adb backup] 版本=%d 压缩=%s 加密=%s，tar 条目 %d" % (version, "是" if compressed else "否", encrypted, len(members))]
    log.append("  应用包名: %s" % (", ".join(sorted(pkgs)) or "(未识别)"))
    log.append("  可疑条目(%d):" % len(sus))
    for s in sus[:30]:
        log.append("    [%s] %s (%d 字节)" % ("目录" if s["name"].endswith("/") else "文件", s["name"], s["size"]))
    if grep:
        log.append("  grep %r 命中 %d 条:" % (a.grep, len(entries)))
        for e in entries[:40]:
            log.append("    %-70s %d" % (e["name"], e["size"]))
    payload_out = {"ok": True, "version": version, "compressed": compressed, "encrypted": encrypted,
                   "entry_count": len(members), "packages": sorted(pkgs), "suspicious": sus[:100],
                   "entries": entries[:max(1, a.max)]}
    print(json.dumps(payload_out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())