#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r12_web_tools.py — 第 12 轮 web 补缺第 2 批 5 个脚本测试（php_serialize_kit / swagger_parse / open_redirect_probe / host_header_probe / param_pollution）。"""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
import tempfile
TMP = tempfile.mkdtemp(prefix="ctfkit-r12-web-")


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
        phrase = {200: b"OK", 302: b"Found", 404: b"Not Found"}.get(code, b"OK")
        lines = [b"HTTP/1.0 " + str(code).encode() + b" " + phrase, b"Content-Length: " + str(len(body)).encode(),
                 b"Connection: close"]
        for k, v in (headers or []):
            lines.append(k.encode() + b": " + v.encode())
        self.wfile.write(b"\r\n".join(lines) + b"\r\n\r\n" + body)
        self.close_connection = True

    def do_GET(self):
        u = urlsplit(self.path)
        qs = parse_qs(u.query)
        if u.path == "/go":
            if "next" in qs:
                self._reply(302, b"", [("Location", qs["next"][0])])
            else:
                self._reply(200, b"ok")
        elif u.path == "/echo-host":
            body = ("host=%s;xfh=%s" % (self.headers.get("Host", ""), self.headers.get("X-Forwarded-Host", ""))).encode()
            self._reply(200, body)
        else:
            self._reply(200, b"ok")


def start():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def tmp(name, content):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(content)
    return p


def test_r12_web_php_serialize_kit():
    src = 'a:2:{s:4:"user";s:5:"admin";s:4:"pass";s:3:"123";}'
    j = run_json("web/21_extra/php_serialize_kit.py", "--action", "parse", "--text", src)
    assert j["ok"] is True and j["value"] == {"user": "admin", "pass": "123"}, j
    j2 = run_json("web/21_extra/php_serialize_kit.py", "--action", "build", "--text", json.dumps({"user": "admin", "pass": "123"}))
    assert j2["serialized"] == src, j2
    j3 = run_json("web/21_extra/php_serialize_kit.py", "--action", "patch", "--text", src, "--find", "admin", "--replace", "administrator")
    assert j3["replacements"] == 1 and 's:13:"administrator"' in j3["serialized"], j3
    j4 = run_json("web/21_extra/php_serialize_kit.py", "--action", "parse", "--text", 'O:8:"stdClass":1:{s:1:"a";s:1:"b";}')
    assert j4["value"] == {"__class__": "stdClass", "a": "b"}, j4
    code, out, _ = run("web/21_extra/php_serialize_kit.py", "--action", "parse", "--text", "x:1;")
    assert code == 2 and json.loads(out)["ok"] is False


def test_r12_web_swagger_parse():
    doc = {"swagger": "2.0", "info": {"title": "Demo", "version": "1"},
           "host": "api.example.com", "basePath": "/v1",
           "paths": {"/user": {"get": {"summary": "get user", "parameters": [{"name": "id", "in": "query", "required": True}]},
                               "post": {"summary": "create", "parameters": [{"name": "body", "in": "body"}]}},
                     "/ping": {"get": {}}}}
    p = tmp("swagger.json", json.dumps(doc))
    j = run_json("web/21_extra/swagger_parse.py", "--file", p)
    assert j["ok"] is True and j["spec_version"] == "2.0" and j["base_url"] == "http://api.example.com/v1", j
    assert j["path_count"] == 2 and j["endpoint_count"] == 3, j
    get_user = [e for e in j["endpoints"] if e["method"] == "GET" and e["path"] == "/user"][0]
    assert get_user["params"] == [{"name": "id", "in": "query", "required": True}], get_user
    assert set(j["param_names"]) == {"id", "body"}, j["param_names"]
    code, out, _ = run("web/21_extra/swagger_parse.py", "--file", tmp("not_swagger.json", '{"foo":1}'))
    assert code == 2 and json.loads(out)["ok"] is False


def test_r12_web_open_redirect_probe():
    srv, base = start()
    try:
        j = run_json("web/21_extra/open_redirect_probe.py", "--url", base + "/go", "--params", "next,url")
        assert j["ok"] is True and j["tested"] == 2, j
        assert j["hits"] == [{"param": "next", "status": 302, "location": "http://evil.example/"}], j["hits"]
        assert any("next" in f and "开放重定向" in f for f in j["findings"]), j["findings"]
        j2 = run_json("web/21_extra/open_redirect_probe.py", "--url", base + "/safe", "--params", "next,url")
        assert j2["hits"] == [] and j2["reflected"] == [] and j2["findings"] == [], j2
    finally:
        srv.shutdown()
        srv.server_close()


def test_r12_web_host_header_probe():
    srv, base = start()
    try:
        j = run_json("web/21_extra/host_header_probe.py", "--url", base + "/echo-host")
        assert j["ok"] is True and len(j["probes"]) == 2, j
        assert all(p.get("reflected") is True for p in j["probes"]), j["probes"]
        assert len(j["findings"]) == 2, j["findings"]
        j2 = run_json("web/21_extra/host_header_probe.py", "--url", base + "/fixed")
        assert all(p.get("reflected") is False for p in j2["probes"]) and j2["findings"] == [], j2
    finally:
        srv.shutdown()
        srv.server_close()


def test_r12_web_param_pollution():
    j = run_json("web/21_extra/param_pollution.py", "--url", "http://x.test/p?a=1&b=2", "--param", "a", "--value", "2")
    assert j["ok"] is True and j["variant_count"] == 6, j
    by = {v["style"]: v for v in j["variants"]}
    assert set(by) == {"duplicated", "replaced", "array-bracket", "indexed", "encoded-sep", "comma"}, set(by)
    assert "a=1" in by["duplicated"]["query"] and "a=2" in by["duplicated"]["query"] and "b=2" in by["duplicated"]["query"], by["duplicated"]
    assert by["replaced"]["query"] == "a=2&b=2", by["replaced"]
    assert "a%5B%5D=1&a%5B%5D=2" in by["array-bracket"]["query"], by["array-bracket"]
    assert "a%5B0%5D=1" in by["indexed"]["query"], by["indexed"]
    assert "1%26a%3D2" in by["encoded-sep"]["query"], by["encoded-sep"]
    assert "1%2C2" in by["comma"]["query"], by["comma"]


def test_r12_web_scripts_help():
    for s in ("php_serialize_kit", "swagger_parse", "open_redirect_probe", "host_header_probe", "param_pollution"):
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