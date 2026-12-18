#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r25_watch_tools.py — 第 25 轮（automation · 定时巡检 7 个脚本）行为 + 属性测试。

被覆盖脚本（全部 scripts/automation/）：
  watch_url.py     URL 指纹巡检（快照对比：首次 / 不变 / 变更 / 无响应 / HEAD / 超时 / 坏快照）
  watch_config.py  巡检清单 add / update / remove / list + 非法输入（exit 2, {"ok": false}）
  watch_due.py     到期判定（边界恰好到期 / 未到期剩余秒 / 从未巡检 / 缺状态文件）
  watch_run.py     执行器（首轮 first=true / --due-only 跳过未到期 / 内容变更 changed=[sha256,...] / 历史 JSONL / 状态 last_run）
  watch_loop.py    循环巡检（多轮汇总 / --stop-on-change 提前停 / 非法 count）
  watch_report.py  历史汇总（跳过坏行 / 可用率 / 状态码分布 / 变更时间线 / Markdown --out）
  lab_patrol.py    靶场巡检（默认路径拼接 / 首次 / 不变 / 变更 / 坏快照）
  + 7 个脚本乱传参不吐 Traceback、退出码 ∈ {0,1,2}
本地用 threading 的 http.server 提供可改内容（/、/vuln/get、/slow、/boom、404），不依赖外网。
"""
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r25-watch-")
STATE = {"version": 1}
TEXTS = {"/": "hello lab", "/vuln/get": "id=1"}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/plain; charset=utf-8", head=False):
        # 本机回环怪癖：一条连接只有第一次 write 的数据能到达客户端 → 状态行+头+体拼成一次 write（同 test_automation2_tools）
        phrase = {200: "OK", 404: "Not Found", 500: "Internal Server Error"}.get(status, "OK")
        hdr = ("HTTP/1.0 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nServer: CTFkitTestLab\r\nConnection: close\r\n\r\n"
               % (status, phrase, ctype, len(body))).encode("utf-8")
        self.wfile.write(hdr + (b"" if head else body))
        self.close_connection = True

    def _body(self):
        p = urllib.parse.urlparse(self.path).path
        if p in ("/", "/vuln/get"):
            text = "<html><head><title>CTFkit Lab</title></head><body>v%s %s %s</body></html>" % (
                STATE["version"], TEXTS[p], p)
            return 200, text.encode("utf-8"), "text/html; charset=utf-8"
        return 404, b"not found", "text/plain"

    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        if p == "/slow":
            time.sleep(1.5)
            self._send(200, b"slow", head=False)
            return
        if p == "/boom":
            self._send(500, b"server error", head=False)
            return
        st, body, ctype = self._body()
        self._send(st, body, ctype, head=False)

    def do_HEAD(self):
        st, body, ctype = self._body()
        self._send(st, body, ctype, head=True)


httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:%d" % httpd.server_address[1]


def run(script, *args, timeout=60, as_json=True):
    cmd = [sys.executable, os.path.join(SCRIPTS, "automation", script)] + list(args) + (["--json"] if as_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0, timeout=60):
    code, out, err = run(script, *args, timeout=timeout)
    assert code == expect, (script, args, code, out[-400:], err[-400:])
    j = json.loads(out)
    if code != 0:
        assert j.get("ok") is False, (script, j)
    return j


def tmp(name):
    return os.path.join(TMP, name)


def closed_port_url():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return "http://127.0.0.1:%d/" % port


# ── watch_url ────────────────────────────────────────────────────────────────
def test_watch_url_snapshot_lifecycle():
    snap = tmp("wu/snap.json")
    url = BASE + "/"
    j1 = run_json("watch_url.py", "--url", url, "--snapshot", snap)
    assert j1["ok"] is True and j1["total"] == 1 and j1["ok_count"] == 1 and j1["changed_count"] == 0, j1
    r = j1["targets"][0]
    assert r["first_seen"] is True and r["changed"] == [] and r["status"] == 200 and r["title"] == "CTFkit Lab", r
    assert len(r["sha256"]) == 64 and r["length"] > 0 and r["server"] == "CTFkitTestLab", r
    saved = json.load(open(snap, encoding="utf-8"))
    assert saved["targets"][url]["sha256"] == r["sha256"], saved

    # 第二次没变 → rc 0，first_seen=false，无 changed
    j2 = run_json("watch_url.py", "--url", url, "--snapshot", snap)
    r2 = j2["targets"][0]
    assert j2["ok"] is True and r2["first_seen"] is False and r2["changed"] == [], r2
    assert r2["sha256"] == r["sha256"], r2

    # 改服务器内容 → rc 1，ok=false，changed 含 sha256/length，快照更新
    old_sha = r["sha256"]
    STATE["version"] += 1
    j3 = run_json("watch_url.py", "--url", url, "--snapshot", snap, expect=1)
    r3 = j3["targets"][0]
    assert r3["first_seen"] is False and "sha256" in r3["changed"], r3
    assert r3["changed_detail"]["sha256"]["old"] == old_sha and r3["changed_detail"]["sha256"]["new"] == r3["sha256"], r3
    saved3 = json.load(open(snap, encoding="utf-8"))
    assert saved3["targets"][url]["sha256"] == r3["sha256"], saved3
    # 再跑一次又恢复安静
    j4 = run_json("watch_url.py", "--url", url, "--snapshot", snap)
    assert j4["ok"] is True and j4["targets"][0]["changed"] == [], j4


def test_watch_url_multi_head_errors_and_bad_snapshot():
    # 多 URL（逗号 + 空白混合）；/boom 返回 500 也算拿到响应但 ok=false → rc 1
    j = run_json("watch_url.py", "--url", "%s/, %s/vuln/get" % (BASE, BASE))
    assert j["ok"] is True and j["total"] == 2 and j["ok_count"] == 2, j
    jb = run_json("watch_url.py", "--url", BASE + "/boom", expect=1)
    assert jb["ok"] is False and jb["targets"][0]["status"] == 500 and jb["targets"][0]["error"] == "", jb
    # HEAD 方法：状态 200，不解析 title
    jh = run_json("watch_url.py", "--url", BASE + "/", "--method", "HEAD")
    assert jh["ok"] is True and jh["targets"][0]["status"] == 200 and jh["targets"][0]["title"] == "", jh
    # 无响应（端口没人听）
    ju = run_json("watch_url.py", "--url", closed_port_url(), "--timeout", "0.8", expect=1)
    assert ju["ok"] is False and ju["targets"][0]["status"] == 0 and ju["targets"][0]["error"] != "", ju
    # 超时（/slow 睡 1.5s，timeout 0.3）
    jt = run_json("watch_url.py", "--url", BASE + "/slow", "--timeout", "0.3", expect=1)
    assert jt["ok"] is False and jt["targets"][0]["status"] == 0 and jt["targets"][0]["error"] != "", jt
    # 坏 URL 不崩
    jbad = run_json("watch_url.py", "--url", "zzz", expect=1)
    assert jbad["ok"] is False and jbad["targets"][0]["status"] == 0, jbad
    # 坏快照 → rc 2 + ok false
    bad = tmp("wu_bad/snap.json")
    os.makedirs(os.path.dirname(bad), exist_ok=True)
    open(bad, "w", encoding="utf-8").write("{not json")
    je = run_json("watch_url.py", "--url", BASE + "/", "--snapshot", bad, expect=2)
    assert "快照" in je["error"], je
    # --url 只有分隔符 → rc 2
    jn = run_json("watch_url.py", "--url", " , ; ", expect=2)
    assert jn["ok"] is False, jn


# ── watch_config ─────────────────────────────────────────────────────────────
def test_watch_config_crud_and_validation():
    wl = tmp("cfg/watchlist.json")
    j = run_json("watch_config.py", "--file", wl, "--add", "http://127.0.0.1:8899/", "--name", "本地靶场", "--interval", "5", "--expect", "200")
    assert j["ok"] is True and j["action"] == "added" and j["count"] == 1, j
    t = j["target"]
    assert t["url"] == "http://127.0.0.1:8899/" and t["name"] == "本地靶场" and t["interval_min"] == 5.0 and t["expect_status"] == 200, t
    # 重复 add → update（不新增）
    j2 = run_json("watch_config.py", "--file", wl, "--add", "http://127.0.0.1:8899/", "--name", "改名", "--interval", "2.5")
    assert j2["action"] == "updated" and j2["count"] == 1 and j2["target"]["name"] == "改名" and j2["target"]["interval_min"] == 2.5, j2
    assert j2["target"]["expect_status"] is None, j2
    j3 = run_json("watch_config.py", "--file", wl, "--add", "https://example.com/path")
    assert j3["action"] == "added" and j3["count"] == 2, j3
    jl = run_json("watch_config.py", "--file", wl, "--list")
    assert jl["ok"] is True and jl["count"] == 2 and len(jl["targets"]) == 2, jl
    # 非法 add
    for bad_args in (["--add", "ftp://x/"], ["--add", "not-a-url"], ["--add", "http://x/", "--interval", "0"],
                     ["--add", "http://x/", "--interval", "abc"], ["--add", "http://x/", "--expect", "99"]):
        je = run_json("watch_config.py", "--file", wl, *bad_args, expect=2)
        assert je["ok"] is False and je["error"], (bad_args, je)
    # 真正执行循环校验
    for bad_args in (["--add", "ftp://x/"], ["--add", "http://x/", "--interval", "0"], ["--add", "http://x/", "--expect", "700"]):
        code, out, err = run("watch_config.py", "--file", wl, *bad_args)
        assert code == 2 and json.loads(out)["ok"] is False, (bad_args, code, out)
    # 无动作 / 多动作
    je1 = run_json("watch_config.py", "--file", wl, expect=2)
    assert je1["ok"] is False, je1
    je2 = run_json("watch_config.py", "--file", wl, "--list", "--remove", "http://127.0.0.1:8899/", expect=2)
    assert je2["ok"] is False, je2
    # remove
    jr = run_json("watch_config.py", "--file", wl, "--remove", "http://127.0.0.1:8899/")
    assert jr["action"] == "removed" and jr["count"] == 1 and jr["targets"][0]["url"] == "https://example.com/path", jr
    jr2 = run_json("watch_config.py", "--file", wl, "--remove", "http://127.0.0.1:8899/", expect=2)
    assert jr2["ok"] is False, jr2
    # 坏清单文件
    bad = tmp("cfg_bad/watchlist.json")
    os.makedirs(os.path.dirname(bad), exist_ok=True)
    open(bad, "w", encoding="utf-8").write("[]")
    jb = run_json("watch_config.py", "--file", bad, "--list", expect=2)
    assert jb["ok"] is False, jb
    # 不存在的清单 --list → 空清单 rc 0
    jn = run_json("watch_config.py", "--file", tmp("cfg_none/watchlist.json"), "--list")
    assert jn["count"] == 0 and jn["targets"] == [], jn


# ── watch_due ────────────────────────────────────────────────────────────────
def test_watch_due_boundaries():
    wl = tmp("due/watchlist.json")
    os.makedirs(os.path.dirname(wl), exist_ok=True)
    json.dump({"watchlist": [
        {"url": "http://a/", "name": "A", "interval_min": 5},
        {"url": "http://b/", "name": "B", "interval_min": 10},
        {"url": "http://c/", "name": "C", "interval_min": 1},
    ]}, open(wl, "w", encoding="utf-8"))
    now = 10000000
    st = tmp("due/state.json")
    json.dump({"targets": {"http://a/": {"last_run": now - 300}, "http://b/": {"last_run": now - 100}}}, open(st, "w", encoding="utf-8"))
    j = run_json("watch_due.py", "--file", wl, "--state", st, "--now", str(now))
    assert j["ok"] is True and j["total"] == 3 and j["due_count"] == 2 and j["waiting_count"] == 1, j
    due_urls = {r["url"]: r for r in j["due"]}
    assert set(due_urls) == {"http://a/", "http://c/"}, due_urls
    assert due_urls["http://a/"]["overdue_s"] == 0 and due_urls["http://a/"]["reason"] == "已到期", due_urls["http://a/"]
    assert due_urls["http://c/"]["reason"] == "从未巡检" and due_urls["http://c/"]["last_run"] is None, due_urls["http://c/"]
    w = j["waiting"][0]
    assert w["url"] == "http://b/" and w["next_in_s"] == 500 and w["due_at"] == now + 500, w
    # 状态文件不存在 → 全部从未巡检
    j2 = run_json("watch_due.py", "--file", wl, "--state", tmp("due/nope.json"), "--now", str(now))
    assert j2["due_count"] == 3 and j2["waiting_count"] == 0, j2
    # 非法 --now / 缺清单 → rc 2
    je = run_json("watch_due.py", "--file", wl, "--now", "abc", expect=2)
    assert je["ok"] is False, je
    je2 = run_json("watch_due.py", "--file", tmp("due/missing.json"), "--now", str(now), expect=2)
    assert je2["ok"] is False, je2


# ── watch_run ────────────────────────────────────────────────────────────────
def test_watch_run_state_history_and_due_only():
    wl = tmp("run/watchlist.json")
    os.makedirs(os.path.dirname(wl), exist_ok=True)
    json.dump({"watchlist": [
        {"url": BASE + "/", "name": "首页", "interval_min": 5},
        {"url": BASE + "/vuln/get", "name": "查询", "interval_min": 5},
    ]}, open(wl, "w", encoding="utf-8"))
    st, hist = tmp("run/state.json"), tmp("run/history.jsonl")
    j1 = run_json("watch_run.py", "--file", wl, "--state", st, "--history", hist, "--now", "1000")
    assert j1["ok"] is True and j1["checked"] == 2 and j1["ok_count"] == 2 and j1["changed_count"] == 0, j1
    assert all(r["first"] is True and r["changed"] == [] for r in j1["results"]), j1["results"]
    assert len(open(hist, encoding="utf-8").read().strip().splitlines()) == 2
    state = json.load(open(st, encoding="utf-8"))
    assert state["targets"][BASE + "/"]["last_run"] == 1000 and state["targets"][BASE + "/"]["last_ok"] is True, state

    # 未到期（interval 5 分钟 = 300s）→ --due-only 全跳过，不写历史
    j2 = run_json("watch_run.py", "--file", wl, "--state", st, "--history", hist, "--due-only", "--now", "1100")
    assert j2["ok"] is True and j2["checked"] == 0 and j2["skipped_not_due"] == 2, j2
    assert len(open(hist, encoding="utf-8").read().strip().splitlines()) == 2

    # 改 /vuln/get 内容；到 1400 到期 → 巡检 2 个，只有 /vuln/get 变更 1 个（ok 仍为 true：都能访问）
    TEXTS["/vuln/get"] += "&changed=1"
    j3 = run_json("watch_run.py", "--file", wl, "--state", st, "--history", hist, "--due-only", "--now", "1400")
    assert j3["ok"] is True and j3["checked"] == 2 and j3["changed_count"] == 1, j3
    by_url = {r["url"]: r for r in j3["results"]}
    assert "sha256" in by_url[BASE + "/vuln/get"]["changed"] and by_url[BASE + "/vuln/get"]["changed_detail"]["sha256"]["old"] is not None, by_url[BASE + "/vuln/get"]
    assert by_url[BASE + "/"]["changed"] == [] and by_url[BASE + "/"]["first"] is False, by_url[BASE + "/"]
    lines = [json.loads(x) for x in open(hist, encoding="utf-8").read().strip().splitlines()]
    assert len(lines) == 4 and sum(1 for e in lines if e["changed"]) == 1, lines
    state3 = json.load(open(st, encoding="utf-8"))
    assert state3["targets"][BASE + "/"]["last_run"] == 1400 and state3["updated"] == 1400, state3

    # 再次 --due-only 1450 → 全跳过
    j4 = run_json("watch_run.py", "--file", wl, "--state", st, "--history", hist, "--due-only", "--now", "1450")
    assert j4["checked"] == 0 and j4["skipped_not_due"] == 2, j4

    # 文件缺失 / 格式坏 → rc 2 + ok false
    je = run_json("watch_run.py", "--file", tmp("run/missing.json"), "--state", st, "--history", hist, "--now", "2000", expect=2)
    assert je["ok"] is False, je
    badwl = tmp("run/bad.json"); open(badwl, "w", encoding="utf-8").write("{}")
    je2 = run_json("watch_run.py", "--file", badwl, "--state", st, "--history", hist, "--now", "2000", expect=2)
    assert je2["ok"] is False, je2
    je3 = run_json("watch_run.py", "--file", wl, "--state", st, "--history", hist, "--now", "oops", expect=2)
    assert je3["ok"] is False, je3


# ── watch_loop ───────────────────────────────────────────────────────────────
def test_watch_loop_rounds_and_stop_on_change():
    wl = tmp("loop/watchlist.json")
    os.makedirs(os.path.dirname(wl), exist_ok=True)
    json.dump({"watchlist": [{"url": BASE + "/", "name": "首页", "interval_min": 5}]}, open(wl, "w", encoding="utf-8"))
    st, hist = tmp("loop/state.json"), tmp("loop/history.jsonl")
    j = run_json("watch_loop.py", "--file", wl, "--state", st, "--history", hist, "--interval", "0", "--count", "3", "--now", "5000")
    assert j["ok"] is True and j["rounds"] == 3 and j["checked_total"] == 3 and j["changed_total"] == 0, j
    assert j["stopped_early"] is False and [r["at"] for r in j["per_round"]] == [5000, 5000, 5000], j["per_round"]
    assert len(open(hist, encoding="utf-8").read().strip().splitlines()) == 3

    # 内容变更 + --stop-on-change（--count 5 但第一轮就停）
    STATE["version"] += 1
    j2 = run_json("watch_loop.py", "--file", wl, "--state", st, "--history", hist, "--interval", "0", "--count", "5",
                  "--now", "6000", "--stop-on-change")
    assert j2["ok"] is True and j2["rounds"] == 1 and j2["changed_total"] == 1 and j2["stopped_early"] is True, j2
    # 时间推进：--now 与 --interval 2 → 各轮逻辑时间 7000/7002/7004
    j3 = run_json("watch_loop.py", "--file", wl, "--state", st, "--history", hist, "--interval", "2", "--count", "3", "--now", "7000")
    assert j3["rounds"] == 3 and [r["at"] for r in j3["per_round"]] == [7000, 7002, 7004], j3["per_round"]
    # 非法 count / interval
    for bad in (["--count", "0"], ["--count", "1.5"], ["--count", "abc"], ["--interval", "-1"], ["--now", "xx"]):
        je = run_json("watch_loop.py", "--file", wl, "--state", st, "--history", hist, *bad, expect=2)
        assert je["ok"] is False, (bad, je)


# ── watch_report ─────────────────────────────────────────────────────────────
def test_watch_report_aggregate_markdown_and_bad_history():
    hist = tmp("report/history.jsonl")
    os.makedirs(os.path.dirname(hist), exist_ok=True)
    events = [
        {"ts": 1000, "url": "http://a/", "name": "站点A", "ok": True, "status": 200, "ms": 5, "sha256": "aaa", "title": "A", "first": True, "changed": [], "changed_detail": {}},
        {"ts": 1100, "url": "http://a/", "name": "站点A", "ok": True, "status": 200, "ms": 7, "sha256": "aaa", "title": "A", "first": False, "changed": [], "changed_detail": {}},
        {"ts": 1200, "url": "http://a/", "name": "站点A", "ok": False, "status": 500, "ms": 9, "sha256": "bbb", "title": "A", "first": False,
         "changed": ["sha256", "status"], "changed_detail": {"sha256": {"old": "aaa", "new": "bbb"}, "status": {"old": 200, "new": 500}}},
        {"ts": 1300, "url": "http://b/", "name": "", "ok": True, "status": 200, "ms": 3, "sha256": "ccc", "title": "B", "first": True, "changed": [], "changed_detail": {}},
    ]
    with open(hist, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
        f.write("not json at all\n")
        f.write('{"no_url": true}\n')
        f.write("\n")
    out_md = tmp("report/out.md")
    j = run_json("watch_report.py", "--history", hist, "--out", out_md)
    assert j["ok"] is True and j["events"] == 4 and j["skipped_lines"] == 2, j
    by = {t["url"]: t for t in j["targets"]}
    a = by["http://a/"]
    assert a["total"] == 3 and a["ok_count"] == 2 and a["fail_count"] == 1 and a["availability_pct"] == 66.7, a
    assert a["status_counts"] == {"200": 2, "500": 1} and a["changed_count"] == 1, a
    assert a["first_ts"] == 1000 and a["last_ts"] == 1200 and a["name"] == "站点A", a
    assert a["latest"]["status"] == 500 and a["latest"]["ok"] is False, a
    b = by["http://b/"]
    assert b["availability_pct"] == 100.0 and b["changed_count"] == 0 and b["name"] == "", b
    assert len(j["changes"]) == 1 and j["changes"][0]["url"] == "http://a/" and set(j["changes"][0]["changed"]) == {"sha256", "status"}, j["changes"]
    md = open(out_md, encoding="utf-8").read()
    assert "| http://a/ | 站点A | 3 | 66.7% |" in md and "sha256: aaa → bbb" in md and "status: 200 → 500" in md, md
    # 空历史 / 缺历史
    empty = tmp("report/empty.jsonl"); open(empty, "w", encoding="utf-8").write("")
    je = run_json("watch_report.py", "--history", empty)
    assert je["ok"] is True and je["events"] == 0 and je["targets"] == [] and je["changes"] == [], je
    jm = run_json("watch_report.py", "--history", tmp("report/nope.jsonl"), expect=2)
    assert jm["ok"] is False, jm
    # 写报告失败（目标目录是个文件）→ rc 2
    blocker = tmp("report/blocker"); open(blocker, "w", encoding="utf-8").write("x")
    jf = run_json("watch_report.py", "--history", hist, "--out", os.path.join(blocker, "sub", "r.md"), expect=2)
    assert jf["ok"] is False and "写报告失败" in jf["error"], jf


# ── lab_patrol ───────────────────────────────────────────────────────────────
def test_lab_patrol_snapshot_and_change():
    snap = tmp("lab/snap.json")
    args = ["--base", BASE, "--paths", "/,/vuln/get", "--snapshot", snap, "--timeout", "2"]
    j1 = run_json("lab_patrol.py", *args)
    assert j1["ok"] is True and j1["total"] == 2 and j1["ok_count"] == 2 and j1["changed_count"] == 0, j1
    assert all(c["first_seen"] is True and c["changed"] == [] and c["status"] == 200 for c in j1["checks"]), j1["checks"]
    assert [c["path"] for c in j1["checks"]] == ["/", "/vuln/get"], j1["checks"]
    j2 = run_json("lab_patrol.py", *args)
    assert j2["ok"] is True and all(c["first_seen"] is False for c in j2["checks"]), j2
    # 改 /vuln/get 内容 → 只有它 changed，rc 1
    TEXTS["/vuln/get"] = "id=1&flag=changed"
    j3 = run_json("lab_patrol.py", *args, expect=1)
    assert j3["ok"] is False and j3["ok_count"] == 2 and j3["changed_count"] == 1, j3
    by = {c["path"]: c for c in j3["checks"]}
    assert "sha256" in by["/vuln/get"]["changed"] and by["/"]["changed"] == [], by
    # 端点 404 → ok false rc 1
    j4 = run_json("lab_patrol.py", "--base", BASE, "--paths", "/nope", expect=1)
    assert j4["ok"] is False and j4["checks"][0]["status"] == 404, j4
    # 坏快照（目录当快照文件）→ rc 2
    je = run_json("lab_patrol.py", "--base", BASE, "--paths", "/", "--snapshot", TMP, expect=2)
    assert je["ok"] is False, je


# ── 乱传参不吐 Traceback（与 monkey 视角一致） ───────────────────────────────
def test_r25_scripts_junk_args_no_traceback():
    scripts = ["watch_url.py", "watch_config.py", "watch_due.py", "watch_run.py", "watch_loop.py", "watch_report.py", "lab_patrol.py"]
    junk_cases = [
        [], ["--bogus"], ["--file", tmp("nope/x.json")], ["--url", "zzz"], ["--history", tmp("nope/h.jsonl")],
        ["--base", "xx", "--paths", "/"], ["--count", "-5", "--interval", "abc"], ["--snapshot", TMP, "--url", "http://127.0.0.1:1/"],
    ]
    for s in scripts:
        for args in junk_cases:
            code, out, err = run(s, *args)
            assert code in (0, 1, 2), (s, args, code)
            assert "Traceback (most recent call last):" not in out and "Traceback (most recent call last):" not in err, (s, args, out[-300:], err[-300:])


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    t0 = time.time()
    for name, fn in tests:
        try:
            fn(); passed += 1; print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e)); print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    print("\n%d passed, %d failed / %d total (%.1fs)" % (passed, len(failed), len(tests), time.time() - t0))
    return 1 if failed else 0


if __name__ == "__main__":
    code = main()
    try:
        httpd.shutdown()
    except Exception:
        pass
    sys.exit(code)