#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sqlite_dump.py — 通用 SQLite 数据库结构与内容抽查 + 全库 flag 扫描（CTFkit · 取证 forensics 原创 · 第 16 轮）

取证题给了一个 .db/.sqlite（可能是浏览器/App/聊天记录/订单库）：不确定表结构时先跑它：
列出所有表（表名/列名/行数/SQL 摘要）；--table 指定表时输出样例行（每列值截断预览）；
并扫描全库所有表的文本值里 flag{…} 形态串（给出 表.列 = 值 定位）。
用只读 URI 打开副本（先复制到临时文件，不改原库）。

用法示例：
    python scripts/forensics/sqlite_dump.py --file chat.db
    python scripts/forensics/sqlite_dump.py --file chat.db --table messages --limit 10 --json
"""
import argparse
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile

FLAG_RE = re.compile(r"(?:flag|ctf|nctf|nssctf|iscc)\{[^}\r\n]{1,200}\}", re.I)


def main():
    ap = argparse.ArgumentParser(description="SQLite 通用取证：列表结构/抽样行/全库 flag 扫描（只读副本，不改原文件）",
                                 epilog="示例: sqlite_dump.py --file chat.db --table users --json")
    ap.add_argument("--file", required=True, help="SQLite 数据库文件")
    ap.add_argument("--table", default="", help="只看/导出这张表的样例行")
    ap.add_argument("--limit", type=int, default=10, help="每张表最多输出几行（默认 10）")
    ap.add_argument("--grep", default="", help="只列出「某列值含此关键字」的行（不区分大小写）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    tmpdir = tempfile.mkdtemp(prefix="ctfkit-sql-")
    tmpdb = os.path.join(tmpdir, "db.sqlite")
    try:
        shutil.copy2(a.file, tmpdb)
        for ext in ("-wal", "-shm"):
            if os.path.isfile(a.file + ext):
                shutil.copy2(a.file + ext, tmpdb + ext)
        con = sqlite3.connect("file:%s?mode=ro&immutable=1" % tmpdb.replace("\\", "/"), uri=True)
        names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        tables, samples, flags = [], {}, []
        kw = a.grep.lower()
        for tn in names:
            cols = [r[1] for r in con.execute('PRAGMA table_info("%s")' % tn.replace('"', '""'))]
            try:
                rows_total = con.execute('SELECT COUNT(*) FROM "%s"' % tn.replace('"', '""')).fetchone()[0]
            except sqlite3.DatabaseError:
                rows_total = -1
            tables.append({"name": tn, "rows": rows_total, "columns": cols})
            if a.table and tn != a.table:
                continue
            sel = ", ".join('"%s"' % c.replace('"', '""') for c in cols) if cols else "*"
            try:
                cur = con.execute('SELECT %s FROM "%s" LIMIT ?' % (sel, tn.replace('"', '""')), (max(a.limit, 1),))
                for row in cur.fetchall():
                    rowd = {cols[i] if i < len(cols) else str(i): ("" if v is None else str(v))[:300] for i, v in enumerate(row)}
                    for col, val in rowd.items():
                        for m in FLAG_RE.finditer(val):
                            flags.append({"table": tn, "column": col, "flag": m.group(0)})
                    if kw and not any(kw in v.lower() for v in rowd.values()):
                        continue
                    samples.setdefault(tn, []).append(rowd)
            except sqlite3.DatabaseError as e:
                samples.setdefault(tn, []).append({"_error": str(e)[:120]})
        con.close()
    except sqlite3.DatabaseError as e:
        return fail("SQLite 打开/解析失败（不是 SQLite 文件或已损坏）: %s" % e)
    except Exception as e:
        return fail("读取失败: %s" % e)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    log = ["[SQLite] %s | 表 %d 个 | 全库 flag 命中 %d 处" % (os.path.basename(a.file), len(tables), len(flags))]
    for t in tables:
        log.append("  [表] %-24s 行数=%-6s 列(%d): %s" % (t["name"], t["rows"], len(t["columns"]), ", ".join(t["columns"][:12])))
    for tn, rows in samples.items():
        for r in rows[:a.limit]:
            kv = " | ".join("%s=%s" % (k, v[:40]) for k, v in list(r.items())[:8])
            log.append("    %s: %s" % (tn, kv[:220]))
    for fl in flags[:a.limit]:
        log.append("  [flag] %s.%s = %s" % (fl["table"], fl["column"], fl["flag"]))
    if a.table and a.table not in [t["name"] for t in tables]:
        log.append("  [!] 表 %s 不存在（表名: %s）" % (a.table, ", ".join(t["name"] for t in tables)[:200]))
    payload = {"ok": True, "file": a.file, "table_count": len(tables), "tables": tables[:60], "samples": samples, "flags": flags[:a.limit]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())