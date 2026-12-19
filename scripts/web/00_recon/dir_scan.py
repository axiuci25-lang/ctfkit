#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from vuln_common import *   # 复用 http_noredirect（不跟随跳转）/ Resp / 输出
import _dicts
"""
目录扫描 —— 先把"这站有哪些路径"摸出来
------------------------------------------------------------------
拿到一个站，不知道后台在哪、备份在哪、接口在哪。
拿一个词表逐个 GET 一下，按状态码筛出"存在的"路径。

两个关键点：
  1) 不跟随跳转：301/302 本身就是"这里有东西"的信号，跟过去反而看不到；
  2) 先摸一次"肯定不存在"的路径当基线：很多站把 404 也返回 200（软 404），
     不拿基线比一下，会把一整页垃圾当成发现。
"""
import argparse, concurrent.futures, difflib, random, string, threading, time, urllib.parse

# 内置词表兜底（v1.9.1 起默认从 scripts/dicts/dirs.txt 读取 600+ 条内置目录字典；字典文件缺失时才用这份小表）
BUILTIN = [
    # 后台 / 登录
    "admin", "admin/", "administrator", "manage", "manager", "login", "signin",
    "console", "dashboard", "backend", "system", "cms", "wp-admin/", "wp-login.php",
    # 备份 / 源码 / 配置泄漏
    "backup", "backups", "bak", "old", "www.zip", "www.tar.gz", "site.zip", "db.sql",
    "dump.sql", "config.php", "config.php.bak", "config.bak", ".env", ".env.bak",
    ".git/HEAD", ".svn/entries", ".DS_Store", ".htaccess", "web.config",
    "phpinfo.php", "info.php", "test.php", "shell.php",
    # 常规入口 / 接口
    "robots.txt", "sitemap.xml", "index.php", "index.html", "index.jsp", "index.aspx",
    "api", "api/", "api/v1", "swagger", "swagger-ui.html", "docs", "doc",
    "upload", "uploads", "files", "static", "assets", "public", "images", "img",
    "js", "css", "tmp", "temp", "logs", "log", "cache", "data", "db",
    "user", "users", "member", "members", "profile", "search", "test", "tests",
    "dev", "debug", "status", "health", "actuator", "server-status", ".well-known/",
]

DEFAULT_STATUS = "200,301,302,401,403"


def norm_base(url):
    """把用户给的 URL 规整成"目录前缀"：去掉查询串和锚点，路径末尾补 /。"""
    u = urllib.parse.urlsplit(url)
    if not u.scheme or not u.netloc:
        die("URL 要带协议和域名，例如 http://127.0.0.1:8899")
    path = u.path or "/"
    if not path.endswith("/"):
        path += "/"
    return urllib.parse.urlunsplit((u.scheme, u.netloc, path, "", ""))


def build_paths(words, exts):
    """词表 → 实际要试的路径。exts 给没有扩展名的词各补一份。"""
    out, seen = [], set()
    for w in words:
        w = w.strip()
        if not w or w.startswith("#"):
            continue
        cands = [w]
        base = os.path.basename(w.rstrip("/"))
        if exts and "." not in base and not w.endswith("/"):
            cands += ["%s.%s" % (w, e) for e in exts]
        for c in cands:
            if c not in seen:
                seen.add(c)
                out.append(c)
    return out


def parse_cookie(s):
    out = {}
    for part in (s or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def looks_like_base(r, base):
    """和"肯定不存在"的基线响应长得像 → 判定为软 404，丢掉。"""
    if not base.status or r.status != base.status:
        return False
    if abs(r.length - base.length) <= 8:
        return True
    a, b = r.text[:2000], base.text[:2000]
    if not a or not b:
        return False
    return difflib.SequenceMatcher(None, a, b).ratio() >= 0.92


def main():
    ap = argparse.ArgumentParser(
        description="目录扫描：拿词表逐个 GET，按状态码筛出存在的路径（自动过滤软 404）。",
        epilog="例：python 00_recon/dir_scan.py --url http://127.0.0.1:8899 --ext php,txt")
    ap.add_argument("--url", required=True, help="目标 URL（当目录前缀用）。这是唯一必填项")
    ap.add_argument("--wordlist", help="自定义词表文件，一行一个词；不给就用内置目录字典（scripts/dicts/dirs.txt）")
    ap.add_argument("--no-builtin", action="store_true", help="禁用内置目录字典（此时必须给 --wordlist）")
    ap.add_argument("--ext", help="给没有扩展名的词补这些扩展名，逗号分隔，如 php,bak,txt")
    ap.add_argument("--status", default=DEFAULT_STATUS,
                    help="哪些状态码算发现，默认 " + DEFAULT_STATUS)
    ap.add_argument("--threads", type=int, default=8, help="并发线程数，默认 8")
    ap.add_argument("--timeout", type=float, default=10, help="单次请求超时秒数，默认 10")
    ap.add_argument("--delay", type=float, default=0.0, help="每个请求之间歇几秒，默认 0")
    ap.add_argument("--max", type=int, default=0, help="最多试多少个词，0 = 不限")
    ap.add_argument("--cookie", help="Cookie 字符串，形如 a=1; b=2")
    ap.add_argument("--header", action="append", help="附加请求头，可写多次：--header 'X-Forwarded-For: 1.1.1.1'")
    ap.add_argument("--proxy", help="代理，如 http://127.0.0.1:8080")
    ap.add_argument("--all", action="store_true", help="连软 404 也列出来（默认丢掉）")
    ap.add_argument("--json", action="store_true", help="改为输出 JSON（方便喂给别的脚本）")
    a = ap.parse_args()

    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) sqli-kit/1.0"}
    for h in (a.header or []):
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    cookies = parse_cookie(a.cookie) if a.cookie else None

    try:
        want = {int(x) for x in a.status.replace(" ", "").split(",") if x}
    except ValueError:
        die("--status 写错了，应该像 200,301,403")

    if a.wordlist:
        if not os.path.exists(a.wordlist):
            die("词表文件不存在: " + a.wordlist)
        with open(a.wordlist, encoding="utf-8", errors="replace") as f:
            words = f.read().splitlines()
        dict_source = "custom"
    else:
        if a.no_builtin:
            die("没给 --wordlist，且指定了 --no-builtin（禁用内置目录字典）")
        words = _dicts.load_dirs()
        if not words:
            words = BUILTIN
        dict_source = "builtin"
    exts = [e.strip().lstrip(".") for e in (a.ext or "").split(",") if e.strip()]
    paths = build_paths(words, exts)
    if a.max and a.max > 0:
        paths = paths[:a.max]

    base_url = norm_base(a.url)
    if not a.json:
        info("目标 %s" % base_url)
        info("词表 %d 条（%s）· 并发 %d · 认 %s" % (
            len(paths), _dicts.source_label(dict_source) if dict_source == "builtin" else "自定义词表", a.threads, ",".join(str(x) for x in sorted(want))))

    def get(path):
        if a.delay:
            time.sleep(a.delay)
        return http_noredirect(base_url + path, timeout=a.timeout,
                               headers=headers, cookies=cookies, proxy=a.proxy)

    # 基线：随机一个几乎不可能存在的路径，记下这站"没有"长什么样
    rnd = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(12))
    base = get("__nope_%s__" % rnd)
    if base.status:
        if not a.json:
            info("基线（不存在的路径）%d / %dB —— 状态码和它一样、长度也差不多的会被当软 404 丢掉"
                 % (base.status, base.length))
    else:
        if not a.json:
            warn("基线请求没拿到响应（%s），后面不做软 404 过滤" % (base.text[:80] or "连接失败"))

    found, done = [], [0]
    lock = threading.Lock()

    def work(path):
        r = get(path)
        with lock:
            done[0] += 1
            if not r.status:
                return None
            if r.status not in want:
                return None
            if base.status and not a.all and looks_like_base(r, base):
                return None
            found.append({"path": path, "status": r.status, "len": r.length,
                          "ms": round(r.elapsed * 1000)})
            if not a.json:
                ok("%-28s %s  %dB  %.0fms" % (path, r.status, r.length, r.elapsed * 1000))
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.threads)) as ex:
        list(ex.map(work, paths))

    found.sort(key=lambda x: (x["status"], x["path"]))

    if a.json:
        json_out({"url": base_url,
                  "base": {"status": base.status, "len": base.length},
                  "requests": done[0] + 1,
                  "dict_source": dict_source,
                  "words": len(words),
                  "found": found})
        return

    print()
    if found:
        table([[f["path"], f["status"], f["len"], "%dms" % f["ms"]] for f in found],
              ["路径", "状态", "长度", "耗时"])
        print()
        ok("发现 %d 个路径" % len(found))
        tips = [f["path"] for f in found if f["status"] in (401, 403)]
        if tips:
            warn("401/403 说明存在但要鉴权：%s —— 配上 --cookie 再扫一遍" % ", ".join(tips[:5]))
    else:
        warn("什么都没扫到。换个 --wordlist，或者加 --ext php,bak,txt 再试")
    info("本次共 %d 次请求" % (done[0] + 1))


if __name__ == "__main__":
    main()
