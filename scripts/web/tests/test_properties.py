#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""属性测试 —— 把这一轮修过的每个 bug 都钉成一条可执行的不变量。

只依赖 Python 标准库（和 sqli-kit 的约定一致）。运行：
    python tests/test_properties.py
    python tests/test_properties.py -v

形式化证明与反例记录见 docs/不变量与属性测试.md。
"""
import os
import sys
import re
import random
import sqlite3
import argparse
import importlib.util
import urllib.parse

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if KIT not in sys.path:
    sys.path.insert(0, KIT)
import sqli_common as C  # noqa: E402


def _load(rel, name):
    path = os.path.join(KIT, rel)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


param_scan = _load("01_probe/param_scan.py", "param_scan")
orderby_probe = _load("02_union/orderby_probe.py", "orderby_probe")
flag_hunt = _load("11_ctf/flag_hunt.py", "flag_hunt")


def for_all(gen, prop, trials=300, seed=20261216, name=""):
    """随机抽样 trials 组输入；一旦出现反例立刻抛出（带输入原文与 seed，可复现）。
    证明在文档里；这里负责把证明依赖的边界条件变成机器可检查的断言。"""
    rng = random.Random(seed)
    for i in range(trials):
        x = gen(rng, i)
        if not prop(x):
            raise AssertionError("%s 反例(trial=%d, seed=%s): %r"
                                 % (name or getattr(prop, "__name__", "prop"), i, seed, x))
    return trials


# ---------------------------------------------------------------------------
# B1  guess_dbms：PDO-SQLite 的 "no such table/column/..." 曾被认成 db2
# ---------------------------------------------------------------------------
SQLITE_MSGS = [
    "unrecognized token: \"'1'' LIMIT 0,1\"",
    "no such table: __X__",
    "no such column: __X__",
    "no such function: __X__",
    "no such index: __X__",
    "SELECTs to the left and right of UNION do not have the same number of result columns",
    'near "__X__": syntax error',
    "incomplete input",
    "UNIQUE constraint failed: users.id",
    "NOT NULL constraint failed: users.name",
    "database disk image is malformed",
]
PDO_PREFIXES = [
    "",
    "You have an error in your SQL syntax; ",
    "SQLSTATE[HY000]: General error: 1 ",
    "PDOException: SQLSTATE[HY000]: General error: 1 ",
]


def test_guess_dbms_pdo_sqlite_never_db2():
    def gen(rng, i):
        msg = rng.choice(SQLITE_MSGS).replace("__X__", "t_%d" % rng.randrange(10 ** 6))
        return rng.choice(PDO_PREFIXES) + msg

    def prop(text):
        got = C.guess_dbms(text)
        return got == "sqlite" and got != "db2"

    # 有限语料上的穷举：11 条消息 × 4 种 PDO 壳 = 44 组全部过，不是抽样
    for p in PDO_PREFIXES:
        for m in SQLITE_MSGS:
            assert prop(p + m.replace("__X__", "x")), (p, m)
    # 再随机换表名/列名抽 400 组
    for_all(gen, prop, trials=400, name="pdo-sqlite-dbms")


def test_guess_dbms_known_families():
    cases = [
        ("mysql", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"),
        ("mysql", "Unknown column '4' in 'order clause'"),
        ("mssql", "Microsoft OLE DB Provider for SQL Server: Incorrect syntax near 'x'"),
        ("postgres", "PSQLException: ERROR: unterminated quoted string at or near \"'1\""),
        ("oracle", "ORA-01756: quoted string not properly terminated"),
        ("sqlite", "sqlite3.OperationalError: no such table: users"),
        ("sqlite", "SQLite.Exception: syntax error"),
        ("db2", "DB2 SQL error: SQLCODE=-104, SQLSTATE=42601"),
    ]
    for want, text in cases:
        got = C.guess_dbms(text)
        assert got == want, "guess_dbms(%r) = %r, want %r" % (text, got, want)


def test_is_db_error_wider_than_guess():
    def gen(rng, i):
        msg = rng.choice(SQLITE_MSGS).replace("__X__", "x%d" % i)
        return rng.choice(PDO_PREFIXES) + msg

    for_all(gen, lambda t: C.is_db_error(t), trials=200, name="is-db-error")
    for benign in ["<html><body>hello world</body></html>", "登录成功", "1,2,3", "{}"]:
        assert not C.is_db_error(benign), benign


# ---------------------------------------------------------------------------
# B2  sqlite_ddl_columns：以前用 split(",") 硬切 CREATE TABLE，遇到 DECIMAL(10,2)、
#     引号标识符或表级约束就会切出假列名
# ---------------------------------------------------------------------------
_TYPES = [
    "INTEGER", "TEXT", "DECIMAL(10,2)", "VARCHAR(255)", "NUMERIC(8, 3)",
    "TEXT DEFAULT 'a,b'", "INTEGER DEFAULT (1+2)", "TEXT COLLATE NOCASE",
    "REAL CHECK(c0 > 0)",
]
_CONSTRAINTS = [
    "PRIMARY KEY({a})", "UNIQUE({a}, {b})", "CHECK({a} > 0)",
    "CHECK({a} IN (1,2,3))", "FOREIGN KEY({a}) REFERENCES other(id)",
    "CONSTRAINT c_{n} UNIQUE({a})",
]


def gen_table(rng, i):
    n = rng.randint(1, 6)
    names, defs = [], []
    for k in range(n):
        base = "c%d" % k
        style = rng.choice(["bare", "bare", "dquote", "bracket", "backtick"])
        if style == "bare":
            decl, name = base, base
        elif style == "dquote":
            decl, name = '"%s"' % base, base
        elif style == "bracket":
            decl, name = "[%s col]" % base, base + " col"
        else:
            decl, name = "`%s`" % base, base
        names.append(name)
        defs.append("%s %s" % (decl, rng.choice(_TYPES).replace("c0", base)))
    for _ in range(rng.randint(0, 2)):
        a, b = rng.choice(names), rng.choice(names)
        defs.append(rng.choice(_CONSTRAINTS).format(a=a if " " not in a else "[%s]" % a,
                                                   b=b if " " not in b else "[%s]" % b,
                                                   n=rng.randint(1, 9)))
    return "CREATE TABLE t(%s)" % ", ".join(defs), names


def test_sqlite_ddl_columns_edge_cases():
    cases = [
        ("CREATE TABLE users(id INTEGER, username TEXT, password TEXT)", ["id", "username", "password"]),
        ('CREATE TABLE "my table"("id" INTEGER, [user name] TEXT, `order` INT, CONSTRAINT pk PRIMARY KEY(id))',
         ["id", "user name", "order"]),
        ("CREATE TABLE t(a INTEGER, b DECIMAL(10,2), c TEXT DEFAULT 'x,y', PRIMARY KEY(a), check(c IN (1,2,3)))",
         ["a", "b", "c"]),
        ("CREATE TABLE t(a INT, b INT, UNIQUE(a, b))", ["a", "b"]),
    ]
    for ddl, want in cases:
        got = C.sqlite_ddl_columns(ddl)
        assert got == want, "sqlite_ddl_columns(%r) = %r, want %r" % (ddl, got, want)
    assert C.sqlite_ddl_columns("") == []
    assert C.sqlite_ddl_columns("not a ddl") == []


def test_sqlite_ddl_columns_property():
    def gen(rng, i):
        return gen_table(rng, i)

    def prop(x):
        ddl, want = x
        return C.sqlite_ddl_columns(ddl) == want

    for_all(gen, prop, trials=400, name="sqlite-ddl-columns")


# ---------------------------------------------------------------------------
# B3/B4  UNION 左侧原记录先被 LIMIT 0,1 / fetchone 取走 → 回显列看不到标记；
#        build_inject_url 的 empty_left 必须把 " AND 1=2 " 插在 payload 前
# ---------------------------------------------------------------------------
def test_build_inject_url_roundtrip():
    def gen(rng, i):
        return {
            "orig": rng.choice(["1", "0", "-1", "abc", "", "a b", "a&b=c", "中文", "'"]),
            "quote": rng.choice(["'", '"', ""]),
            "comment": rng.choice(["-- -", "-- ", "#", "/**/", ""]),
            "payload": rng.choice([" UNION SELECT 1,2,3", " ORDER BY 4", " AND 1=1", "", "x'y\"z"]),
            "empty_left": rng.choice([False, True]),
            "key": rng.choice(["id", "wllm", "q", "名称"]),
        }

    def prop(d):
        url = C.build_inject_url("http://t/p?a=1&b=2", d["key"], d["orig"],
                                 d["payload"], d["comment"], d["quote"],
                                 empty_left=d["empty_left"])
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query, keep_blank_values=True)
        want = (d["orig"] or "1") + d["quote"] + (" AND 1=2 " if d["empty_left"] else "") \
            + d["payload"] + d["comment"]
        ok = qs.get(d["key"]) == [want] and qs.get("a") == ["1"] and qs.get("b") == ["2"]
        if d["empty_left"]:
            ok = ok and (" AND 1=2 " in qs[d["key"]][0])
            ok = ok and qs[d["key"]][0].index(" AND 1=2 ") < qs[d["key"]][0].index(d["payload"]) \
                if d["payload"] else ok
        return ok

    for_all(gen, prop, trials=500, name="build-inject-url-roundtrip")


def test_union_empty_left_invariant_with_real_sqlite():
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE users(id INTEGER, username TEXT, password TEXT)")
    con.execute("INSERT INTO users VALUES(1,'xxx','yyy')")

    def run_str(inp):
        return con.execute("SELECT * FROM users WHERE id='%s' LIMIT 0,1" % inp).fetchone()

    def run_num(inp):
        return con.execute("SELECT * FROM users WHERE id=%s LIMIT 0,1" % inp).fetchone()

    # 反例（修复前脚本写法）：SQLite 的 UNION 会按整行排序去重（NULL < 数字 < 文本），
    # 原记录 (1,'xxx','yyy') 排在文本首列 'z' 的 UNION 行前面，fetchone 只拿到原记录 ——
    # 实测挑战返回 xxx/yyy 而不是标记 M2/M3。
    assert run_str("1' UNION SELECT 'z','MARK',3-- ") == (1, "xxx", "yyy")
    # 修复：empty_left 把左查询清空，UNION 行成为唯一行
    assert run_str("1' AND 1=2 UNION SELECT 'z','MARK',3-- ") == ("z", "MARK", 3)
    assert run_str("-1' UNION SELECT 'z','MARK',3-- ") == ("z", "MARK", 3)
    assert run_num("1 AND 1=2 UNION SELECT 'z','MARK',3-- ") == ("z", "MARK", 3)

    # 属性：随机标记值，经 build_inject_url 生成的输入，在字符型/数字型两边都必须回显
    rng = random.Random(99)
    for _ in range(200):
        mark = "".join(rng.choice("abcdef0123456789") for _ in range(8))
        payload = " UNION SELECT 1,'%s',3" % mark
        for quote, run in (("'", run_str), ("", run_num)):
            url = C.build_inject_url("http://t/?x=1", "x", "1", payload, "-- -", quote, empty_left=True)
            inp = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["x"][0]
            assert run(inp) == (1, mark, 3), (quote, inp)


# ---------------------------------------------------------------------------
# B5  网络失败(status==0/网关超时)曾被当成 "len-1558 报错" 参与二分
# ---------------------------------------------------------------------------
def test_network_failure_is_never_sql_error():
    def gen(rng, i):
        base_len = rng.choice([0, 10, 1558, 5000, rng.randint(1, 5000)])
        status = rng.choice([0, 408, 429, 502, 503, 504])
        body = rng.choice([b"", b"x" * rng.randint(0, 500), b"<html>busy</html>"])
        return base_len, status, body

    def prop(x):
        base_len, status, body = x
        base = C.Resp(200, {"Content-Type": "text/html"}, b"a" * base_len, 0.01, "http://t")
        r = C.Resp(status, {}, body, 0.01, "http://t")
        st, _ = orderby_probe.probe_state(r, base)
        e, _ = orderby_probe.is_error(r, base)
        return st == "unknown" and e is False

    for_all(gen, prop, trials=300, name="net-fail-not-sql-error")

    # 真 SQL 报错仍然要识别为 error
    base = C.Resp(200, {}, b"a" * 1000, 0.01, "http://t")
    r = C.Resp(200, {}, b"SQLSTATE[HY000]: General error: 1 no such column: x", 0.01, "http://t")
    assert orderby_probe.probe_state(r, base)[0] == "error"
    ok = C.Resp(200, {}, b"a" * 1000, 0.01, "http://t")
    assert orderby_probe.probe_state(ok, base)[0] == "ok"


# ---------------------------------------------------------------------------
# B6  param_scan：真假探针没闭合引号 + score() 在 urlencode 过的 URL 里找 "AND 1=1"
# ---------------------------------------------------------------------------
def test_param_scan_logic_probes_close_quotes():
    assert any(p.startswith("'") and "AND 1=1" in p and p.endswith("-- -") for p in param_scan.LOGICS)
    assert any(p.startswith("'") and "AND 1=2" in p and p.endswith("-- -") for p in param_scan.LOGICS)
    assert any("AND 1=2" in p and p.startswith('"') for p in param_scan.LOGICS)


def test_param_scan_score_pairs_by_probe_metadata():
    base = C.Resp(200, {}, b"x" * 1558, 0.01, "http://t/?id=1")

    def mk(n, probe):
        # URL 字段故意用 urlencode 后的样子（AND+1%3D1）：旧实现就是在这里 grep 不到
        r = C.Resp(200, {}, b"y" * n, 0.01, "http://t/?id=1&id=1%27+AND+1%3D1--+-")
        r.probe = probe
        return r

    s, why = param_scan.score([mk(1558, "' AND 1=1-- -"), mk(1521, "' AND 1=2-- -")], base)
    assert any("真假差" in w for w in why), why

    def gen(rng, i):
        return rng.randint(500, 3000), rng.choice([21, 37, 50, 100, 400])

    def prop(x):
        n, delta = x
        b = C.Resp(200, {}, b"x" * n, 0.01, "http://t/?id=1")
        rs = [mk(n, '" AND 1=1-- -'), mk(n - delta, '" AND 1=2-- -')]
        _, w = param_scan.score(rs, b)
        return any("真假差" in t for t in w)

    for_all(gen, prop, trials=200, name="param-scan-truefalse")

    # 低于 20 字节阈值的波动不算真假差
    _, w = param_scan.score([mk(1000, "' AND 1=1-- -"), mk(985, "' AND 1=2-- -")],
                            C.Resp(200, {}, b"x" * 1000, 0.01, "u"))
    assert not any("真假差" in t for t in w), w


# ---------------------------------------------------------------------------
# B7  Resp.text 读取 Content-Type 时大小写敏感 → charset=gbk 被按 utf-8 解成乱码
# ---------------------------------------------------------------------------
def test_resp_charset_header_case_insensitive():
    raw = "中文测试".encode("gbk")

    def gen(rng, i):
        key = "".join(ch.upper() if rng.random() < 0.5 else ch.lower() for ch in "Content-Type")
        cs = rng.choice(["gbk", "GBK", "Gbk"])
        val = rng.choice(["text/html; charset=%s" % cs, "text/html;charset=%s" % cs])
        return key, val

    def prop(x):
        key, val = x
        r = C.Resp(200, {key: val}, raw, 0.01, "http://t")
        return r.text == "中文测试"

    for_all(gen, prop, trials=200, name="charset-header-case")


# ---------------------------------------------------------------------------
# B8  火绒丢 keep-alive 第 2 个回包（此前已修）：连接必须是短连接
# ---------------------------------------------------------------------------
def _writehead_calls(src):
    out = []
    for m in re.finditer(r"\.writeHead\s*\(", src):
        i = m.end() - 1
        depth, j, q, esc = 0, i, None, False
        while j < len(src):
            ch = src[j]
            if q:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == q:
                    q = None
            else:
                if ch in "'\"`":
                    q = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        out.append(src[i:j + 1])
                        break
            j += 1
    return out


def test_short_lived_connection_invariant():
    low = {k.lower(): v for k, v in C.DEFAULT_HEADERS.items()}
    assert low.get("connection") == "close"

    srv_path = os.path.join(KIT, "gui", "server.mjs")
    # CTFkit 迁入时旧 GUI 已按 Q4=B 归档（scripts/web 不带 gui/）→ 文件不存在就跳过这段源码断言；
    # 源仓库 Desktop\sqli-kit 里 gui/server.mjs 还在，会照常跑。
    if os.path.exists(srv_path):
        srv = open(srv_path, encoding="utf-8").read()
        calls = _writehead_calls(srv)
        assert calls, "没在 gui/server.mjs 扫到 writeHead 调用"
        for c in calls:
            assert re.search(r"Connection\D+close", c, re.I), "writeHead 缺少 Connection: close: " + c[:120]
        assert "keepAliveTimeout = 0" in srv

    # 同门 reverse-kit 的 GUI 一起守（存在才测，保证测试拷走也能跑）
    rk = os.path.join(os.path.dirname(KIT), "reverse-kit", "gui", "server.mjs")
    if os.path.exists(rk):
        rsrv = open(rk, encoding="utf-8").read()
        rcalls = _writehead_calls(rsrv)
        assert rcalls
        for c in rcalls:
            assert re.search(r"Connection\D+close", c, re.I), "reverse-kit writeHead 缺少 Connection: close: " + c[:120]

    lab = open(os.path.join(KIT, "lab", "vuln_lab.py"), encoding="utf-8").read()
    assert lab.count('send_header("Connection", "close")') >= 2


# ---------------------------------------------------------------------------
# B8b 行为测试（QA F15 / T20）：不只断言源码字符串——真起一个本地 server，
# 用 HTTP/1.1 + Connection: keep-alive 发请求，验证：
#   1) 响应头声明 Connection: close；
#   2) 行为上连接确实不可复用：同一个 socket 再发第二个请求，只会得到 EOF /
#      RST / BrokenPipe（或超时无响应），绝不会再返回一个 HTTP 响应。
# 注：Windows 上服务端 close 后客户端首次 recv 有时不报 EOF（RST 延迟到下次 send 才暴露），
#     所以用“第二个请求是否还能得到响应”来判定，而不是死等 EOF。
# ---------------------------------------------------------------------------
def test_short_lived_connection_behavior():
    import socket
    import subprocess
    import time

    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    lab = os.path.join(KIT, "lab", "vuln_lab.py")
    proc = subprocess.Popen([sys.executable, lab, "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        req = ("GET /?id=1 HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
               "Connection: keep-alive\r\n\r\n" % port).encode("ascii")
        sk = None
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                sk = socket.create_connection(("127.0.0.1", port), timeout=1.5)
                break
            except OSError:
                time.sleep(0.15)
        assert sk is not None, "lab server 未在 10s 内就绪"
        try:
            sk.settimeout(3)
            sk.sendall(req)
            buf = b""
            while b"\r\n\r\n" not in buf:
                c = sk.recv(4096)
                if not c:
                    break
                buf += c
            head, _, rest = buf.partition(b"\r\n\r\n")
            head_s = head.decode("latin1")
            m = re.search(r"^Content-Length:\s*(\d+)\s*$", head_s, re.I | re.M)
            assert m, "响应缺少 Content-Length: " + head_s
            need = int(m.group(1))
            body = rest
            while len(body) < need:
                c = sk.recv(4096)
                if not c:
                    break
                body += c
            assert len(body) >= need, "响应体不完整: %d/%d" % (len(body), need)
            # (1) 响应头必须声明 Connection: close
            assert re.search(r"^Connection:\s*close\s*$", head_s, re.I | re.M), head_s
            # (2) 行为：同一个连接不能再发第二个请求
            reusable = False
            try:
                sk.sendall(req)
                more = sk.recv(4096)
                reusable = bool(more)        # 收到数据 = 还能复用 → 违反不变量
            except socket.timeout:
                reusable = True              # 既没关也没回 = 挂着 → 违反不变量
            except OSError:
                reusable = False             # RST / BrokenPipe 等 = 连接已断，符合预期
            assert not reusable, "响应头虽写了 Connection: close，但同一连接上还能继续通信"
        finally:
            sk.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()


# ---------------------------------------------------------------------------
# B9  flag_hunt 多行 group_concat 用 '~' 当内部分隔符，与外层 '~' 边界冲突
# ---------------------------------------------------------------------------
def test_flag_regex_and_separator_invariant():
    def gen(rng, i):
        prefix = "".join(rng.choice("JXQABC") for _ in range(rng.randint(2, 6)))
        body = "".join(rng.choice("abcdef0123456789_") for _ in range(rng.randint(4, 30)))
        return prefix, body

    def prop(x):
        prefix, body = x
        text = "pre %s{%s} post" % (prefix, body)
        m = flag_hunt.FLAG_RE.search(text)
        return bool(m) and m.group(0) == "%s{%s}" % (prefix, body)

    for_all(gen, prop, trials=300, name="flag-regex")
    assert flag_hunt.FLAG_RE.search("JXQ{abc\ndef}") is None

    # flag_hunt 内部拼接分隔符不得与外层包裹符冲突（源码级断言）
    src = open(os.path.join(KIT, "11_ctf", "flag_hunt.py"), encoding="utf-8").read()
    assert "group_concat(%s,'|||')" in src
    assert "group_concat(%s,'~')" not in src


# ---------------------------------------------------------------------------
# 运行器
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="sqli-kit 属性测试")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    tests = [(k, v) for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e))
            print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
            if a.verbose:
                import traceback
                traceback.print_exc()
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())