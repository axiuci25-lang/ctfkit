#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r11_web_tools.py — 第 11 轮 web 老方向补缺 5 个脚本行为测试（jwt_attack / form_extract / cors_probe / graphql_introspect / sec_header_audit）。"""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")


def run(script, *args, timeout=120, with_json=True):
    cmd = [sys.executable, os.path.join(SCRIPTS, script)] + list(args) + (["--json"] if with_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0, timeout=120):
    code, out, err = run(script, *args, timeout=timeout)
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, code, body=b"ok", headers=None):
        phrase = {200: b"OK", 404: b"Not Found"}.get(code, b"OK")
        lines = [b"HTTP/1.0 " + str(code).encode() + b" " + phrase, b"Content-Length: " + str(len(body)).encode(),
                 b"Connection: close"]
        for k, v in (headers or []):
            lines.append(k.encode() + b": " + v.encode())
        self.wfile.write(b"\r\n".join(lines) + b"\r\n\r\n" + body)   # 单次 write（本机回环怪癖）
        self.close_connection = True

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/cors-open":
            self._reply(200, b"data", [("Access-Control-Allow-Origin", "*")])
        elif p == "/cors-evil":
            self._reply(200, b"data", [("Access-Control-Allow-Origin", self.headers.get("Origin", "")),
                                       ("Access-Control-Allow-Credentials", "true")])
        elif p == "/good":
            self._reply(200, b"hi", [("Content-Security-Policy", "default-src 'self'"), ("X-Frame-Options", "DENY"),
                                     ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                                     ("Strict-Transport-Security", "max-age=31536000"), ("Permissions-Policy", "geolocation=()"),
                                     ("Set-Cookie", "sid=1; HttpOnly; Secure; SameSite=Lax")])
        elif p == "/bad":
            self._reply(200, b"hi", [("Server", "nginx/1.0"), ("X-Powered-By", "PHP/7.4"), ("Set-Cookie", "sid=1")])
        else:
            self._reply(404, b"nope")

    def do_OPTIONS(self):
        p = self.path.split("?")[0]
        if p == "/cors-evil":
            self._reply(204, b"", [("Access-Control-Allow-Origin", self.headers.get("Origin", "")),
                                   ("Access-Control-Allow-Credentials", "true"), ("Access-Control-Allow-Methods", "GET,POST")])
        else:
            self._reply(204, b"")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(n)
        if self.path.split("?")[0] == "/graphql":
            schema = {"data": {"__schema": {
                "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
                "types": [
                    {"kind": "OBJECT", "name": "Query", "fields": [
                        {"name": "hello", "args": [], "type": {"name": "String", "kind": "SCALAR"}},
                        {"name": "user", "args": [{"name": "id"}], "type": {"name": "User", "kind": "OBJECT"}}]},
                    {"kind": "OBJECT", "name": "User", "fields": [{"name": "name", "args": [], "type": {"name": "String", "kind": "SCALAR"}}]},
                ]}}}
            self._reply(200, json.dumps(schema).encode(), [("Content-Type", "application/json")])
        else:
            self._reply(404, b"plain text not json")


def start():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def b64u(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def make_jwt(secret="secret", payload=None):
    h = b64u(b'{"alg":"HS256","typ":"JWT"}')
    raw = json.dumps(payload if payload is not None else {"sub": "1", "role": "admin"}, separators=(",", ":")).encode()
    p = b64u(raw)
    sig = b64u(hmac.new(secret.encode(), (h + "." + p).encode(), hashlib.sha256).digest())
    return h + "." + p + "." + sig


def test_r11_web_jwt_attack():
    tok = make_jwt("secret")
    j = run_json("web/21_extra/jwt_attack.py", "--token", tok, "--mode", "decode")
    assert j["ok"] is True and j["header"]["alg"] == "HS256" and j["payload"]["role"] == "admin" and j["sig_len"] == 32, j
    jb = run_json("web/21_extra/jwt_attack.py", "--token", tok, "--mode", "brute", "--secrets", "wrong,secret")
    assert jb["found_secret"] == "secret" and jb["tried"] == 2, jb
    jn = run_json("web/21_extra/jwt_attack.py", "--token", tok, "--mode", "none")
    assert len(jn["forged"]) == 2 and jn["forged"][0].endswith("."), jn["forged"]
    fhdr = json.loads(base64.urlsafe_b64decode(jn["forged"][0].split(".")[0] + "==").decode())
    assert fhdr["alg"] == "none", fhdr
    code, out, _ = run("web/21_extra/jwt_attack.py", "--token", "not-a-jwt")
    assert code == 2 and json.loads(out)["ok"] is False

    # ---- 新增：4 位纯数字 PIN 枚举（保留前导零 0721）----
    sample_payload = {"username": "bot", "role": "bot", "hint": "/flag", "exp": 1800607674}
    pin_tok = make_jwt("0721", sample_payload)
    jp = run_json("web/21_extra/jwt_attack.py", "--token", pin_tok, "--mode", "brute", "--digits", "4")
    assert jp["ok"] is True and jp["found_secret"] == "0721" and jp["tried"] == 722, jp
    assert jp["digits"] == 4 and jp["pin_space"] == 10000, jp
    lead_tok = make_jwt("07", {"sub": "1"})
    jl = run_json("web/21_extra/jwt_attack.py", "--token", lead_tok, "--mode", "brute", "--digits", "2")
    assert jl["found_secret"] == "07" and jl["tried"] == 8, jl

    # ---- 新增：HS256 重签/伪造（--secret + 多次 --set）----
    jf = run_json("web/21_extra/jwt_attack.py", "--token", pin_tok, "--mode", "forge", "--secret", "0721",
                  "--set", "role=admin", "--set", "username=admin")
    ft = jf["forged_token"]
    parts = ft.split(".")
    assert jf["ok"] is True and len(parts) == 3 and jf["forged"] == [ft], jf
    expect_sig = b64u(hmac.new(b"0721", (parts[0] + "." + parts[1]).encode(), hashlib.sha256).digest())
    assert parts[2] == expect_sig, parts
    hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "==").decode())
    pl = json.loads(base64.urlsafe_b64decode(parts[1] + "==").decode())
    assert hdr["alg"] == "HS256", hdr
    assert pl == {"username": "admin", "role": "admin", "hint": "/flag", "exp": 1800607674}, pl
    # 单个 --set 用逗号分隔多字段，结果一致
    jf2 = run_json("web/21_extra/jwt_attack.py", "--token", pin_tok, "--mode", "forge", "--secret", "0721",
                   "--set", "role=admin,username=admin")
    assert jf2["forged_token"] == ft, jf2
    # 非 JSON 输出也要打印完整三段式 JWT
    code, out, _ = run("web/21_extra/jwt_attack.py", "--token", pin_tok, "--mode", "forge", "--secret", "0721",
                       "--set", "role=admin", with_json=False)
    assert code == 0 and out.strip().splitlines()[-1].count(".") == 2, out
    # forge 缺 --secret 应报错退出
    code, out, _ = run("web/21_extra/jwt_attack.py", "--token", pin_tok, "--mode", "forge", "--set", "role=admin")
    assert code == 2 and json.loads(out)["ok"] is False, (code, out)


def test_r11_web_form_extract():
    html = ('<form action="/login" method="post"><input name="user"><input type="password" name="pass">'
            '<button type="submit">go</button></form><a href="/item?id=1&cat=2">x</a><a href="/p?q=3">y</a>'
            '<script src="/static/app.js"></script>')
    j = run_json("web/21_extra/form_extract.py", "--html", html)
    assert j["ok"] is True and j["form_count"] == 1, j
    fm = j["forms"][0]
    assert fm["action"] == "/login" and fm["method"] == "post", fm
    names = [x["name"] for x in fm["inputs"]]
    assert "user" in names and "pass" in names, names
    assert set(j["params"]) == {"id", "cat", "q"}, j["params"]
    assert j["scripts"] == ["/static/app.js"], j["scripts"]
    code, out, _ = run("web/21_extra/form_extract.py")
    assert code == 2 and json.loads(out)["ok"] is False


def test_r11_web_cors_probe():
    srv, base = start()
    try:
        jo = run_json("web/21_extra/cors_probe.py", "--url", base + "/cors-open")
        assert jo["ok"] is True and jo["get"]["acao"] == "*" and any("ACAO=*" in f for f in jo["findings"]), jo
        je = run_json("web/21_extra/cors_probe.py", "--url", base + "/cors-evil")
        assert je["get"]["acao"] == "http://evil.example" and je["get"]["acac"] == "true", je
        assert any("反射" in f and "凭据" in f for f in je["findings"]), je["findings"]
        jn = run_json("web/21_extra/cors_probe.py", "--url", base + "/nope")
        assert jn["ok"] is True and any("未发现" in f for f in jn["findings"]), jn
    finally:
        srv.shutdown()
        srv.server_close()


def test_r11_web_graphql_introspect():
    srv, base = start()
    try:
        j = run_json("web/21_extra/graphql_introspect.py", "--url", base + "/graphql")
        assert j["ok"] is True and j["query_type"] == "Query" and j["mutation_type"] == "Mutation", j
        names = [o["name"] for o in j["object_types"]]
        assert "Query" in names and "User" in names, names
        assert any(a["type"] == "Query" and a["field"] == "user" and a["args"] == ["id"] for a in j["arg_fields"]), j["arg_fields"]
        code, out, _ = run("web/21_extra/graphql_introspect.py", "--url", base + "/other")
        assert code == 1 and json.loads(out)["ok"] is False, (code, out[-200:])
    finally:
        srv.shutdown()
        srv.server_close()


def test_r11_web_sec_header_audit():
    srv, base = start()
    try:
        g = run_json("web/21_extra/sec_header_audit.py", "--url", base + "/good")
        assert g["ok"] is True and g["missing"] == [] and g["leaks"] == [] and g["cookie_issues"] == [], g
        assert g["score"] == 100 and g["grade"] == "A", g
        b = run_json("web/21_extra/sec_header_audit.py", "--url", base + "/bad")
        assert b["ok"] is True and b["score"] < 60 and b["grade"] in ("C", "D"), b
        assert any("server" in x.lower() for x in b["leaks"]) and any("x-powered-by" in x.lower() for x in b["leaks"]), b["leaks"]
        assert b["cookie_issues"] and b["cookie_issues"][0]["cookie"] == "sid", b["cookie_issues"]
        assert set(b["cookie_issues"][0]["missing"]) == {"HttpOnly", "Secure", "SameSite"}, b["cookie_issues"]
        assert len(b["missing"]) >= 4, b["missing"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_r11_web_scripts_help():
    for s in ("jwt_attack", "form_extract", "cors_probe", "graphql_introspect", "sec_header_audit"):
        code, out, err = run("web/21_extra/%s.py" % s, "--help", with_json=False)
        assert code == 0 and "usage" in out.lower() and "--json" in out, (s, code, out[:80], err[:200])


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e))
            print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())