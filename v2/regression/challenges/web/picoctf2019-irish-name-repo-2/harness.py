#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline replay harness for picoCTF 2019 Irish-Name-Repo 2 (Web/SQLi).

The original service is a PHP + MySQL login form with a weak SQLi keyword
filter (standalone ``OR`` is rejected with ``SQLi detected``).  This harness
replays the same login query semantics against an in-memory SQLite table and
keeps the keyword filter so the regression covers a filtered SQLi target.
ctfkit's UNION-based path uses ``ORDER BY`` / ``UNION SELECT`` rather than
``OR 1=1`` and therefore still reaches the deterministic replay flag.

The original instance used a per-instance dynamic flag; the value below is a
flag published in a public writeup and is fixed here for deterministic
assertions.  This is a replay harness, not the upstream source.
"""
import argparse
import html
import re
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

FLAG = "picoCTF{m0R3_SQL_plz_4273553e}"
WAF_OR = re.compile(r"(?i)\bor\b")


class Handler(BaseHTTPRequestHandler):
    server_version = "IrishNameRepo2Replay/1.0"

    def log_message(self, *args):
        pass

    def _db(self):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE users (id INTEGER, name TEXT, password TEXT, flag TEXT)")
        # admin MUST be the first row: union_extract uses LIMIT 1 and guest's
        # flag is empty.
        db.execute("INSERT INTO users VALUES (1, 'admin', 's3cr3t_admin_pw', ?)", (FLAG,))
        db.execute("INSERT INTO users VALUES (2, 'guest', 'guest', '')")
        return db

    def _send(self, body, status=200, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length > 0 else ""
        qs = parse_qs(raw, keep_blank_values=True)
        if u.path == "/login.php":
            return self._login(qs)
        return self._send("not found", 404, "text/plain; charset=utf-8")

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query, keep_blank_values=True)
        if u.path in ("/", "/login.html"):
            return self._send(
                "<html><body><h1>Admin Login</h1>"
                "<form method='post' action='/login.php'>"
                "Username <input name='username'> Password <input name='password'>"
                "<input type='hidden' name='debug' value='0'>"
                "</form></body></html>"
            )
        if u.path == "/login.php":
            return self._login(qs)
        return self._send("not found", 404, "text/plain; charset=utf-8")

    def _login(self, qs):
        username = qs.get("username", ["guest"])[0]
        password = qs.get("password", ["guest"])[0]
        debug = qs.get("debug", ["0"])[0]
        if WAF_OR.search(username) or WAF_OR.search(password):
            body = "<h1>SQLi detected.</h1>"
            if debug == "1":
                body += "<pre>username: %s\npassword: %s</pre>" % (
                    html.escape(username), html.escape(password)
                )
            return self._send(body)
        sql = (
            "SELECT id, name, password, flag FROM users "
            "WHERE name = '%s' AND password = '%s'" % (username, password)
        )
        try:
            rows = self._db().execute(sql).fetchall()
        except sqlite3.Error as exc:
            return self._send(
                "<h1>SQL error</h1><pre>%s</pre>" % html.escape(str(exc)), 500
            )
        cells = []
        for r in rows:
            cells.append(
                "<tr>%s</tr>" % "".join("<td>%s</td>" % html.escape(str(c)) for c in r)
            )
        body = "<html><body><h1>Results</h1><table>%s</table></body></html>" % "".join(cells)
        return self._send(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18097)
    a = ap.parse_args()
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.daemon_threads = True
    print("READY http://%s:%d/login.php?username=guest&password=guest" % (a.host, srv.server_port), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
