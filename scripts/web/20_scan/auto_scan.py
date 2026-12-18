# -*- coding: utf-8 -*-
"""auto_scan.py —— 一键体检：一个 URL 把所有注入类跑一遍（小白版）

不用懂漏洞分类：脚本按"最容易出结果"的顺序依次跑，最后给一张汇总表 ——
哪类命中、哪类干净。SQL 和 NoSQL 是内置的（快），其余每类各开一个子进程，
某类崩了不影响其他类。
"""
import os
import sys
import json
import tempfile
import subprocess

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from vuln_common import *   # noqa: F401,F403

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SCRIPTS = [
    ("XSS",           "13_xss/xss_scan.py",        []),
    ("路径穿越",      "15_file/traversal_scan.py", []),
    ("SSRF",          "16_ssrf/ssrf_scan.py",      []),
    ("SSTI",          "17_ssti/ssti_scan.py",      []),
    ("命令注入",      "14_cmd/cmd_inject.py",      ["--technique", "echo"]),
    ("头/LDAP/XPath", "19_hdr/hdr_inject.py",      []),
    ("XXE",           "18_xxe/xxe_scan.py",        []),
    ("命令延时",      "14_cmd/cmd_inject.py",      ["--technique", "time"]),
]


def run_script(rel, extra, args):
    script = os.path.join(KIT, rel)
    if not os.path.exists(script):
        return "跳过", "脚本不在: " + rel, 0
    fd, tmp = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        os.unlink(tmp)
    except Exception:
        pass
    cmd = [sys.executable, script, "--url", args.url, "--quiet",
           "--json", tmp, "--timeout", str(args.timeout)]
    if args.param:
        cmd += ["--param", args.param]
    if args.cookie:
        cmd += ["--cookie", args.cookie]
    for h in args.header or []:
        cmd += ["--header", h]
    if args.proxy:
        cmd += ["--proxy", args.proxy]
    cmd += extra
    try:
        subprocess.run(cmd, capture_output=True, timeout=args.timeout * 40 + 60)
    except Exception as e:
        return "失败", str(e)[:50], 0
    rows = []
    if os.path.exists(tmp):
        try:
            with open(tmp, "r", encoding="utf-8") as f:
                rows = json.load(f) or []
        except Exception:
            rows = []
        try:
            os.unlink(tmp)
        except Exception:
            pass
    return grade(rows)


def grade(rows):
    if not rows:
        return "干净", "没发现", 0
    best = rows[0]
    for r in rows:
        if LEVEL.get(r.get("level")) == "确认":
            best = r
            break
    return LEVEL.get(best.get("level"), "?"), (best.get("name") or "")[:26], len(rows)


def main():
    ap = base_parser("一键体检：一个 URL 跑完所有注入类")
    a = ap.parse_args()
    info("目标: " + a.url)
    info("共 %d 类，SQL/NoSQL 内置先跑，命令延时排最后（最慢）" % (len(SCRIPTS) + 2))
    probe = mk_probe(a)
    data, hits = [], []

    for name, fn in [("SQL 注入", quick_sql), ("NoSQL 注入", quick_nosql)]:
        lvl, why, n = grade(fn(probe))
        data.append([name, lvl, why, str(n)])
        if lvl in ("确认", "疑似"):
            hits.append(name)
        print("  [%s] %s：%s" % (lvl, name, why))

    for name, rel, extra in SCRIPTS:
        lvl, why, n = run_script(rel, extra, a)
        data.append([name, lvl, why, str(n)])
        if lvl in ("确认", "疑似"):
            hits.append(name)
        print("  [%s] %s：%s" % (lvl, name, why))

    print()
    clean = [["" if c is None else str(c) for c in row] for row in data]
    table(clean, ["检测类", "结论", "说明", "条数"])
    if hits:
        ok("命中 %d 类：%s" % (len(hits), "、".join(hits)))
    else:
        info("没有确认项。先跑 01_probe/waf_fingerprint.py 看是不是被 WAF 拦了。")
    if a.json_out:
        json_out(a.json_out, {"url": a.url, "rows": data})
    return 0


if __name__ == "__main__":
    sys.exit(main())
