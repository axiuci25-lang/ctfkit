#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sqli_common import *
"""
源码审计 —— 找"把用户输入直接拼进 SQL"的那几行
------------------------------------------------------------------
注入的根因只有一句话：SQL 是字符串拼出来的，而拼进去的部分来自用户。
所以审计就是找拼接点，看它的右边是不是用户输入。
本脚本按危险模式扫一遍，按风险分级，顺便告诉你正确写法长什么样。
"""
import argparse, os, re

# (语言, 正则, 风险, 说明)
RULES = [
    ("py",  r"""(execute|executemany)\s*\(\s*(f["']|["'].*%\s*\(|\s*\w+\s*\+\s*["'])""", "高",
     "字符串拼接/格式化直接进 execute —— 教科书级注入点"),
    ("py",  r"""["']\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*%\s*""", "高",
     "用 % 格式化拼 SQL，右边若是变量就能注入"),
    ("py",  r"""\.format\s*\([^)]*\)\s*\)""", "中",
     "format 拼 SQL，看插进去的是不是用户输入"),
    ("py",  r"""execute\s*\(\s*["'][^"']*["']\s*\+\s*\w+""", "高",
     "字符串加号拼 SQL"),
    ("php", r"""\$(_(GET|POST|REQUEST|COOKIE))\s*\[""", "中",
     "取了外部输入 —— 关键看它后面有没有拼进 query"),
    ("php", r"""(mysql_query|mysqli_query|->query)\s*\([^)]*\$""", "高",
     "query 里直接放了变量"),
    ("js",  r"""(query|execute|raw)\s*\(\s*[`"'][^`"']*\$\{""", "高",
     "模板字符串拼 SQL（JS 最常见写法）"),
    ("js",  r"""(query|execute)\s*\(\s*["'][^"']*["']\s*\+""", "高",
     "字符串加号拼 SQL"),
    ("java", r"""(createQuery|createNativeQuery|executeQuery|executeUpdate)\s*\([^)]*\+""", "高",
     "JPQL/SQL 拼接"),
    ("go",   r"""(Query|Exec|QueryRow)\s*\(\s*(fmt\.Sprintf|["'][^"']*["']\s*\+)""", "高",
     "Go 里用 Sprintf 拼 SQL"),
    ("any",  r"""\bOR\b\s+["']?1["']?\s*=\s*["']?1""", "低",
     "代码里出现 1=1（可能是测试残留或后门）"),
]

EXTS = {".py": "py", ".php": "php", ".js": "js", ".mjs": "js", ".ts": "js",
        ".java": "java", ".go": "go", ".rb": "any", ".asp": "any", ".aspx": "any"}
SKIP = {".git", "node_modules", "__pycache__", "venv", ".venv", "dist", "build"}

def walk(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP]
        for fn in fns:
            ext = os.path.splitext(fn)[1].lower()
            if ext in EXTS:
                yield os.path.join(dp, fn), EXTS[ext]

def main():
    ap = argparse.ArgumentParser(
        description="源码审计：扫一遍业务代码，找出把用户输入拼进 SQL 的行。",
        epilog="例：python 10_defense/code_audit.py --dir ./src --json")
    ap.add_argument("--dir", required=True, help="源码目录")
    ap.add_argument("--ext", help="只看某类文件，如 py / php / js")
    ap.add_argument("--max", type=int, default=200, help="最多报多少条，默认 200")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if not os.path.isdir(a.dir):
        die("目录不存在：%s" % a.dir)

    findings = []
    for path, lang in walk(a.dir):
        if a.ext and lang != a.ext:
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except Exception:
            continue
        rel = os.path.relpath(path, a.dir)
        for idx, line in enumerate(lines, 1):
            if len(line) > 400:
                continue
            for rl, pat, risk, note in RULES:
                if rl != "any" and rl != lang:
                    continue
                if re.search(pat, line, re.I):
                    findings.append({"file": rel, "line": idx, "risk": risk,
                                     "note": note, "code": line.strip()[:160]})
                    break

    findings.sort(key=lambda x: {"高": 0, "中": 1, "低": 2}.get(x["risk"], 3))
    findings = findings[:a.max]

    if a.json:
        json_out({"root": a.dir, "count": len(findings), "findings": findings})
        return

    print()
    if not findings:
        ok("没扫到明显的拼接点。注意：正则只能抓常见写法，别当免罪符")
        return
    hi = sum(1 for f in findings if f["risk"] == "高")
    rows = [["%s:%d" % (f["file"], f["line"]), f["risk"], f["code"][:70]] for f in findings]
    table(rows, ["位置", "风险", "代码"])
    print()
    if hi:
        bad("高危 %d 处。修法只有一个方向：把值当值传，别当字符串拼" % hi)
        info("Python: cursor.execute(\"SELECT * FROM t WHERE id=%s\", (uid,))")
        info("PHP   : $stmt = $pdo->prepare(\"SELECT * FROM t WHERE id=?\"); $stmt->execute([$id]);")
        info("JS    : db.query(\"SELECT * FROM t WHERE id=$1\", [id])")
    else:
        warn("没扫到高危项，但有 %d 处中/低风险，人工过一眼" % len(findings))

if __name__ == "__main__":
    main()
