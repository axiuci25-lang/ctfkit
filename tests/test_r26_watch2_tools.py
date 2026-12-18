#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r26_watch2_tools.py — 第 26 轮（automation · 定时巡检增强 4 个脚本）行为 + 属性测试。

覆盖：
  watch_alert.py    关键词/状态码告警：无告警 rc0 / 关键词命中(大小写不敏感+次数+上下文) / 正则命中 matches / 状态码不符 / 500 / 无响应 network / 非法正则与状态码 rc2
  watch_diff.py     响应体 diff：首次记录 / 一致 / 变更（added+removed+diff_preview+store 更新）/ --max-lines 截断 / 无响应不覆盖 store / 非法 --max-lines rc2
  watch_notify.py   变更通知：变更+失败文案 / 坏行跳过 / --last 截取 / 无变更文案 / --run-notify 调 win_notify / 缺历史 rc2
  watch_compare.py  多份报告对比：report JSON（regressions/improvements/new/removed/delta/status_changed）/ history JSONL 输入 / 缺文件与坏格式 rc2
  + 4 脚本乱传参不吐 Traceback、退出码 ∈ {0,1,2}
本地用 threading http.server（单次 write 响应，适配本机回环怪癖），不依赖外网。
"""
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-r26-watch2-")
STATE = {"page": "<html><body>flag{test_flag} Admin Panel</body></html>"}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, status, body, ctype="text/html; charset=utf-8"):
        phrase = {200: "OK", 404: "Not Found", 500: "Internal Server Error"}.get(status, "OK")
        hdr = ("HTTP/1.0 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nServer: CTFkitR26Lab\r\nConnection: close\r\n\r\n"
               % (status, phrase, ctype, len(body))).encode("utf-8")
        self.wfile.write(hdr + body)
        self.close_connection = True

    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        if p == "/":
            self._reply(200, STATE["page"].encode("utf-8"))
        elif p == "/plain":
            self._reply(200, b"hello plain text", "text/plain; charset=utf-8")
        elif p == "/boom":
            self._reply(500, b"server error body", "text/plain; charset=utf-8")
        else:
            self._reply(404, b"not found", "text/plain; charset=utf-8")


httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:%d" % httpd.server_address[1]


def run(script, *args, timeout=60, as_json=True):
    cmd = [sys.executable, os.path.join(SCRIPTS, "automation", script)] + list(args) + (["--json"] if as_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0, timeout=60):
    code, out, err = run(script, *args, timeout=timeout)
    assert code == expect, (script, args, code, out[-500:], err[-500:])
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


# ── watch_alert ──────────────────────────────────────────────────────────────
def test_watch_alert_keyword_regex_and_status():
    # 无告警：关键词不在页面 + 状态码 200
    j0 = run_json("watch_alert.py", "--url", BASE + "/", "--keywords", "not_here, zzz", "--expect-status", "200")
    assert j0["ok"] is True and j0["alert_count"] == 0 and j0["alerts"] == [] and j0["status"] == 200, j0
    assert j0["checked_keywords"] == ["not_here", "zzz"], j0
    # 关键词命中（大小写不敏感，ADMIN 命中 Admin）+ flag 命中
    j1 = run_json("watch_alert.py", "--url", BASE + "/", "--keywords", "FLAG, admin", "--expect-status", "200", expect=1)
    assert j1["ok"] is False and j1["alert_count"] == 2, j1
    kinds = {a["pattern"]: a for a in j1["alerts"]}
    assert kinds["FLAG"]["kind"] == "keyword" and kinds["FLAG"]["count"] == 2, kinds  # flag{test_flag} 里出现两次 flag
    assert "flag{test_flag}" in kinds["FLAG"]["contexts"][0], kinds["FLAG"]
    assert kinds["admin"]["kind"] == "keyword" and kinds["admin"]["count"] == 1, kinds["admin"]
    assert "Admin" in kinds["admin"]["contexts"][0], kinds["admin"]
    # 正则命中：matches 给完整匹配文本
    j2 = run_json("watch_alert.py", "--url", BASE + "/", "--regex", r"flag\{[a-z_]+\}", expect=1)
    assert j2["ok"] is False and len(j2["alerts"]) == 1, j2
    a = j2["alerts"][0]
    assert a["kind"] == "regex" and a["pattern"] == r"flag\{[a-z_]+\}" and a["count"] == 1 and a["matches"] == ["flag{test_flag}"], a
    # 状态码不符：期望 404 实际 200；/boom 实际 500 期望 200
    j3 = run_json("watch_alert.py", "--url", BASE + "/", "--expect-status", "404", expect=1)
    assert j3["alert_count"] == 1 and j3["alerts"][0]["kind"] == "status" and j3["alerts"][0]["actual"] == 200 and j3["alerts"][0]["expected"] == 404, j3
    j4 = run_json("watch_alert.py", "--url", BASE + "/boom", expect=1)
    assert j4["alerts"][0]["kind"] == "status" and j4["alerts"][0]["actual"] == 500, j4
    # 无响应 → network 告警（不吐 Traceback）
    j5 = run_json("watch_alert.py", "--url", closed_port_url(), "--timeout", "0.8", expect=1)
    assert j5["ok"] is False and j5["alerts"][0]["kind"] == "network" and j5["status"] == 0, j5
    # 非法正则 / 非法状态码 → rc 2
    je = run_json("watch_alert.py", "--url", BASE + "/", "--regex", "(", expect=2)
    assert "正则" in je["error"], je
    je2 = run_json("watch_alert.py", "--url", BASE + "/", "--expect-status", "abc", expect=2)
    assert je2["ok"] is False, je2
    je3 = run_json("watch_alert.py", "--url", BASE + "/", "--expect-status", "999", expect=2)
    assert je3["ok"] is False, je3


def test_watch_alert_evaluate_pure_property():
    """纯函数 evaluate：小写重复关键词计数、无命中不算告警、正则多个命中。"""
    sys.path.insert(0, os.path.join(SCRIPTS, "automation"))
    import watch_alert as A
    import re
    text = "flag{a} FLAG{b} nothing here flag{c}"
    alerts = A.evaluate("http://x/", 200, text, "", 200, ["flag", "nope"], [re.compile(r"(?i)flag\{[abc]\}")])
    kw = {a["pattern"]: a for a in alerts if a["kind"] == "keyword"}
    assert set(kw) == {"flag"} and kw["flag"]["count"] == 3, kw
    assert kw["flag"]["contexts"][0].lower().startswith("flag"), kw["flag"]
    rx = [a for a in alerts if a["kind"] == "regex"][0]
    assert rx["count"] == 3 and [m.lower() for m in rx["matches"]] == ["flag{a}", "flag{b}", "flag{c}"], rx
    assert A.evaluate("http://x/", 200, "no keywords", "", 200, ["zzz"], []) == []
    alerts2 = A.evaluate("http://x/", 0, "", "TimeoutError: x", 200, [], [])
    assert len(alerts2) == 1 and alerts2[0]["kind"] == "network", alerts2


# ── watch_diff ───────────────────────────────────────────────────────────────
def test_watch_diff_lifecycle_truncate_and_no_overwrite_on_error():
    store = tmp("diff/body.txt")
    url = BASE + "/"
    # 首次：写 store、first=true、未变更 → rc 0
    j1 = run_json("watch_diff.py", "--url", url, "--store", store)
    assert j1["ok"] is True and j1["first"] is True and j1["changed"] is False and j1["identical"] is False, j1
    old_body = STATE["page"]
    assert open(store, encoding="utf-8").read() == old_body, "首次应把响应体写入 store"
    assert j1["sha256_new"] == j1["sha256_prev"] or j1["sha256_prev"] == "", j1
    # 一致：changed=false identical=true rc 0
    j2 = run_json("watch_diff.py", "--url", url, "--store", store)
    assert j2["ok"] is True and j2["first"] is False and j2["changed"] is False and j2["identical"] is True, j2
    assert j2["diff_preview"] == [] and j2["added_lines"] == 0 and j2["removed_lines"] == 0, j2
    # 变更：旧行被删 + 新行增加
    STATE["page"] = "<html><body>flag{new_flag} Admin Panel</body></html>\nnew line one\nnew line two"
    j3 = run_json("watch_diff.py", "--url", url, "--store", store, expect=1)
    assert j3["ok"] is False and j3["first"] is False and j3["changed"] is True and j3["identical"] is False, j3
    assert j3["added_lines"] >= 2 and j3["removed_lines"] >= 1, j3
    assert j3["diff_lines_total"] == len(j3["diff_preview"]) or j3["diff_lines_total"] >= len(j3["diff_preview"]), j3
    prev = j3["diff_preview"]
    assert any(x.startswith("+") and not x.startswith("+++") and "new line one" in x for x in prev), prev
    assert any(x.startswith("-") and not x.startswith("---") for x in prev), prev
    assert j3["sha256_prev"] != j3["sha256_new"], j3
    assert open(store, encoding="utf-8").read() == STATE["page"], "变更后应更新 store"
    # 再跑一致
    j4 = run_json("watch_diff.py", "--url", url, "--store", store)
    assert j4["changed"] is False and j4["identical"] is True, j4
    # --max-lines 截断：只展示前 2 行，但 diff_lines_total 大于 2
    STATE["page"] += "\nline three\nline four\nline five"
    j5 = run_json("watch_diff.py", "--url", url, "--store", store, "--max-lines", "2", expect=1)
    assert j5["changed"] is True and len(j5["diff_preview"]) == 2 and j5["diff_lines_total"] > 2, j5
    # 无响应：不覆盖 store，rc 1
    saved = open(store, encoding="utf-8").read()
    j6 = run_json("watch_diff.py", "--url", closed_port_url(), "--store", store, "--timeout", "0.8", expect=1)
    assert j6["ok"] is False and j6["status"] == 0 and j6["error"] != "" and j6["changed"] is False, j6
    assert open(store, encoding="utf-8").read() == saved, "请求失败不应覆盖旧 store"
    # 非法 --max-lines → rc 2
    je = run_json("watch_diff.py", "--url", url, "--store", store, "--max-lines", "-1", expect=2)
    assert je["ok"] is False, je


def test_watch_diff_pure_function():
    sys.path.insert(0, os.path.join(SCRIPTS, "automation"))
    import watch_diff as D
    same = D.diff_texts("a\nb\n", "a\nb\n", 10)
    assert same == (False, 0, [], 0, 0), same
    changed, total, preview, added, removed = D.diff_texts("a\nb\nc", "a\nX\nc\nd", 50)
    assert changed is True and added == 2 and removed == 1 and total == len(preview), (changed, total, preview, added, removed)
    changed2, total2, preview2, added2, removed2 = D.diff_texts("a\nb\nc", "a\nX\nc\nd", 1)
    assert changed2 is True and len(preview2) == 1 and total2 == total, (total2, preview2)


# ── watch_notify ─────────────────────────────────────────────────────────────
def test_watch_notify_compose_and_run_notify():
    hist = tmp("notify/history.jsonl")
    os.makedirs(os.path.dirname(hist), exist_ok=True)
    events = [
        {"ts": 1000, "url": "http://a/", "name": "站点A", "ok": True, "status": 200, "changed": [], "changed_detail": {}},
        {"ts": 1100, "url": "http://a/", "name": "站点A", "ok": True, "status": 200, "changed": ["sha256"], "changed_detail": {"sha256": {"old": "1", "new": "2"}}},
        {"ts": 1200, "url": "http://b/", "name": "", "ok": False, "status": 500, "error": "", "changed": [], "changed_detail": {}},
        {"ts": 1300, "url": "http://a/", "name": "站点A", "ok": True, "status": 200, "changed": ["sha256", "length"], "changed_detail": {}},
    ]
    with open(hist, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
        f.write("bad json line\n")
        f.write('{"no_url": true}\n')
    j = run_json("watch_notify.py", "--history", hist, "--title", "我的巡检")
    assert j["ok"] is True and j["events"] == 4 and j["skipped_lines"] == 2, j
    assert j["change_count"] == 2 and j["failure_count"] == 1 and j["title"] == "我的巡检", j
    assert "http://a/" in j["message"] and "sha256,length" in j["message"] and "http://b/" in j["message"], j["message"]
    assert "状态码 500" in j["message"] or "500" in j["message"], j["message"]
    # --last 1 → 只看最后一条（变更）
    j2 = run_json("watch_notify.py", "--history", hist, "--last", "1")
    assert j2["events"] == 1 and j2["change_count"] == 1 and j2["failure_count"] == 0, j2
    # 无变更无失败 → 文案含「无变更」
    calm = tmp("notify/calm.jsonl")
    open(calm, "w", encoding="utf-8").write(json.dumps({"ts": 1, "url": "http://ok/", "ok": True, "status": 200, "changed": []}) + "\n")
    j3 = run_json("watch_notify.py", "--history", calm)
    assert j3["change_count"] == 0 and j3["failure_count"] == 0 and "无变更" in j3["message"], j3
    # --run-notify 调 win_notify（不弹窗，只打印/提示音）
    j4 = run_json("watch_notify.py", "--history", hist, "--run-notify", "--beep")
    assert j4["ok"] is True and j4["notified"] is True and j4["notify_error"] == "", j4
    # 缺历史 / 非法 last → rc 2
    je = run_json("watch_notify.py", "--history", tmp("notify/nope.jsonl"), expect=2)
    assert je["ok"] is False, je
    je2 = run_json("watch_notify.py", "--history", hist, "--last", "0", expect=2)
    assert je2["ok"] is False, je2


def test_watch_notify_compose_pure_limits():
    sys.path.insert(0, os.path.join(SCRIPTS, "automation"))
    import watch_notify as N
    evs = [{"ts": i, "url": "http://u%d/" % i, "name": "n%d" % i, "ok": True, "status": 200, "changed": ["sha256"]} for i in range(7)]
    title, body, cc, fc = N.compose(evs, title="T", max_items=3)
    assert title == "T" and cc == 7 and fc == 0, (title, cc, fc)
    assert body.count("· ") == 3 and "其余 4 条略" in body, body


# ── watch_compare ────────────────────────────────────────────────────────────
def test_watch_compare_report_json_and_history_inputs():
    rep1 = tmp("cmp/r1.json"); rep2 = tmp("cmp/r2.json")
    os.makedirs(os.path.dirname(rep1), exist_ok=True)

    def tgt(url, avail, total, changed, status, ok, name=""):
        return {"url": url, "name": name, "availability_pct": avail, "total": total, "ok_count": round(avail * total / 100.0),
                "changed_count": changed, "latest": {"status": status, "ok": ok, "ts": 1}}
    json.dump({"ok": True, "targets": [
        tgt("http://a/", 100.0, 2, 0, 200, True, "A"),
        tgt("http://b/", 50.0, 2, 1, 500, False),
        tgt("http://c/", 90.0, 10, 0, 200, True),
    ]}, open(rep1, "w", encoding="utf-8"))
    json.dump({"ok": True, "targets": [
        tgt("http://a/", 50.0, 2, 2, 500, False, "A"),
        tgt("http://b/", 100.0, 2, 1, 200, True),
        tgt("http://d/", 100.0, 1, 0, 200, True),
    ]}, open(rep2, "w", encoding="utf-8"))
    j = run_json("watch_compare.py", "--before", rep1, "--after", rep2)
    assert j["ok"] is True and j["urls"] == 4, j
    assert j["new_targets"] == ["http://d/"] and j["removed_targets"] == ["http://c/"], j
    assert j["regressions"] == ["http://a/"] and j["improvements"] == ["http://b/"], j
    by = {r["url"]: r for r in j["compared"]}
    a = by["http://a/"]
    assert a["trend"] == "regressed" and a["availability_before"] == 100.0 and a["availability_after"] == 50.0 and a["availability_delta"] == -50.0, a
    assert a["status_before"] == 200 and a["status_after"] == 500 and a["status_changed"] is True, a
    assert a["changed_before"] == 0 and a["changed_after"] == 2 and a["changed_delta"] == 2, a
    b = by["http://b/"]
    assert b["trend"] == "improved" and b["availability_delta"] == 50.0 and b["status_changed"] is True, b
    assert by["http://c/"]["status"] == "removed" and by["http://d/"]["status"] == "new", by
    # history JSONL 输入（同 URL 前后可用率 100% → 50%）
    h1 = tmp("cmp/h1.jsonl"); h2 = tmp("cmp/h2.jsonl")
    with open(h1, "w", encoding="utf-8") as f:
        for ts in (1, 2):
            f.write(json.dumps({"ts": ts, "url": "http://x/", "ok": True, "status": 200, "changed": []}) + "\n")
    with open(h2, "w", encoding="utf-8") as f:
        f.write(json.dumps({"ts": 3, "url": "http://x/", "ok": True, "status": 200, "changed": []}) + "\n")
        f.write(json.dumps({"ts": 4, "url": "http://x/", "ok": False, "status": 500, "changed": []}) + "\n")
    j2 = run_json("watch_compare.py", "--before", h1, "--after", h2)
    r = j2["compared"][0]
    assert r["url"] == "http://x/" and r["availability_before"] == 100.0 and r["availability_after"] == 50.0 and r["availability_delta"] == -50.0, r
    assert j2["regressions"] == ["http://x/"] and r["total_delta"] == 0 and r["status_changed"] is True, j2
    # 缺文件 / 坏格式 → rc 2
    je = run_json("watch_compare.py", "--before", tmp("cmp/nope.json"), "--after", rep2, expect=2)
    assert je["ok"] is False, je
    bad = tmp("cmp/bad.txt"); open(bad, "w", encoding="utf-8").write("just some garbage, not json")
    je2 = run_json("watch_compare.py", "--before", rep1, "--after", bad, expect=2)
    assert je2["ok"] is False and ("格式" in je2["error"] or "既不是" in je2["error"]), je2


# ── 乱传参不吐 Traceback ─────────────────────────────────────────────────────
def test_r26_scripts_junk_args_no_traceback():
    scripts = ["watch_alert.py", "watch_diff.py", "watch_notify.py", "watch_compare.py"]
    junk_cases = [
        [], ["--bogus"], ["--url", "zzz"], ["--url", "zzz", "--keywords", "x"], ["--url", BASE + "/", "--regex", "(", "--expect-status", "999"],
        ["--url", BASE + "/", "--store", TMP], ["--history", tmp("nope/h.jsonl")], ["--before", tmp("nope/a"), "--after", tmp("nope/b")],
        ["--last", "0"], ["--max-lines", "oops"],
    ]
    for s in scripts:
        for args in junk_cases:
            code, out, err = run(s, *args)
            assert code in (0, 1, 2), (s, args, code)
            assert "Traceback (most recent call last):" not in out and "Traceback (most recent call last):" not in err, (s, args, out[-300:], err[-300:])


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn(); passed += 1; print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e)); print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    code = main()
    try:
        httpd.shutdown()
    except Exception:
        pass
    sys.exit(code)