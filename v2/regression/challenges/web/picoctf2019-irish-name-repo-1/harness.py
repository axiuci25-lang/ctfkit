#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline replay harness for picoCTF 2019 Irish-Name-Repo 1 (Web/SQLi).

The original service is a PHP + MySQL login form.  To keep the regression
suite self-contained and fast this harness replays the vulnerable query
semantics against an in-memory SQLite table:

    SELECT id, name, password, flag FROM users
    WHERE name = '<username>' AND password = '<password>'

The original challenge used a per-instance dynamic flag; the value below is
the flag published in a public writeup and is fixed here so the regression
result is deterministic.  This is a replay harness, not the upstream source.
"""
import argparse
import html
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

FLAG = "picoCTF{s0m3_SQL_c218b685}"


class Handler(BaseHTTPRequestHandler):
    server_version = "IrishNameRepoReplay/1.0"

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

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query, keep_blank_values=True)
        if u.path in ("/", "/login.html"):
            return self._send(
                "<html><body><h1>Admin Login</h1>"
                "<form method='get' action='/login.php'>"
                "Username <input name='username'> Password <input name='password'>"
                "</form></body></html>"
            )
        if u.path == "/login.php":
            username = qs.get("username", ["guest"])[0]
            password = qs.get("password", ["guest"])[0]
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
                    "<tr>%s</tr>"
                    % "".join("<td>%s</td>" % html.escape(str(c)) for c in r)
                )
            body = (
                "<html><body><h1>Results</h1><table>%s</table></body></html>"
                % "".join(cells)
            )
            return self._send(body)
        return self._send("not found", 404, "text/plain; charset=utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18099)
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
