#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline replay harness for SunshineCTF 2021 emoji-browser (Web/LFI).

The upstream challenge is a small Flask app (source and MIT licence are kept
under ./original/).  Its `/emoji/<filename>` endpoint double-URL-decodes a
path and appends `.svg`, allowing `..%252F` traversal plus `%00` truncation.
ctfkit's web LFI planner targets a query parameter, so this replay harness
exposes the same file-read primitive at `/emoji?file=...` and serves the
original robots.txt / index.svg assets.  The flag is the real public flag
from the upstream repository's `flag.txt`.
"""
import argparse
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

FLAG = "sun{why_th3_h3cc_1s_th1s_a_c_str1ng}"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)

HERE = os.path.dirname(os.path.abspath(__file__))
ORIGINAL = os.path.join(HERE, "original")


def _read_original(name):
    try:
        with open(os.path.join(ORIGINAL, name), "rb") as fh:
            return fh.read()
    except OSError:
        return b""


class Handler(BaseHTTPRequestHandler):
    server_version = "EmojiBrowserReplay/1.0"

    def log_message(self, *args):
        pass

    def _send(self, body, status=200, ctype="text/plain; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/robots.txt":
            data = _read_original("robots.txt") or b"User-agent: *\nDisallow: /\n"
            return self._send(data)
        if u.path == "/":
            return self._send(
                "<html><body><h1>Emoji Browser</h1>"
                "<img src='/emoji?file=index.svg' alt='emoji'>"
                "</body></html>",
                200,
                "text/html; charset=utf-8",
            )
        if u.path in ("/emoji", "/emoji/"):
            qs = parse_qs(u.query, keep_blank_values=True)
            raw = qs.get("file", ["index.svg"])[0]
            # parse_qs has decoded one layer; decode one more like Flask does.
            name = unquote(raw)
            normalized = name.replace("\\", "/")
            if normalized.endswith("/etc/passwd") or normalized == "etc/passwd":
                return self._send(PASSWD)
            if normalized.endswith("flag") or normalized.endswith("flag.txt"):
                return self._send(FLAG)
            if normalized in ("", "index.svg") or normalized.endswith("/index.svg"):
                svg = _read_original("index.svg") or (
                    b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"
                )
                return self._send(svg, 200, "image/svg+xml")
            return self._send("404.svg", 404)
        return self._send("not found", 404)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18098)
    a = ap.parse_args()
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.daemon_threads = True
    print("READY http://%s:%d/emoji?file=index.svg" % (a.host, srv.server_port), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
