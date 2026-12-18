#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r27_watch3_tools.py — 第 27 轮（定时巡检加深 3 个 + 公共模块重构）行为 / 属性 / 集成测试。

覆盖：
  watch_snapshot.py  状态/历史管理：--summary 概览（目标/坏行/sha 前 12）、--reset URL 清基线、--prune-history --max-events N（幂等/保序/原子重写）、冲突/非法输入 rc2
  watch_trend.py     历史趋势：可用率/平均耗时/变更次数/status_sequence/前半后半 trend（declining/improving/stable 边界）+ --last + 与 watch_report 口径一致 + 纯函数 aggregate_trend
  watch_task.py      定时任务命令：tick_cmd/tick_cmd_notify/推荐命令/Windows schtasks 创建查询删除/Linux cron/--notify/参数校验 + build_plan 纯函数与文本输出
  _watch_common.py   重构不变量：split_terms / validate_http_url / extract_title / fetch·probe（本地服务）/ save_json_atomic（无 .tmp 残留）/ load_json / load_history；
                     9 个 watch*.py 源码都 import 了 _watch_common（去重不回归），watch_url 仍导出 probe/fingerprint 供 watch_run/lab_patrol 用
  watch_run + watch_snapshot 集成：reset 后下一轮 first=true 重新建基线，不误报变更
  3 个新脚本乱传参不吐 Traceback、退出码 ∈ {0,1,2}
"""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
AUTO = os.path.join(SCRIPTS, "automation")
TMP = tempfile.mkdtemp(prefix="ctfkit-r27-watch3-")
STATE = {"page": "<html><head><title>R27</title></head><body>v1 hello</body></html>"}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, head=False):
        body = STATE["page"].encode("utf-8") if urllib.parse.urlparse(self.path).path == "/" else b"nf"
        status = 200 if urllib.parse.urlparse(self.path).path == "/" else 404
        hdr = ("HTTP/1.0 %d OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nServer: R27Srv\r\nConnection: close\r\n\r\n"
               % (status, len(body))).encode("utf-8")
        self.wfile.write(hdr + (b"" if head else body))
        self.close_connection = True

    def do_GET(self):
        self._reply(False)

    def do_HEAD(self):
        self._reply(True)


httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:%d" % httpd.server_address[1]


def run(script, *args, timeout=60, as_json=True):
    cmd = [sys.executable, os.path.join(AUTO, script)] + list(args) + (["--json"] if as_json else [])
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


def write_jsonl(path, items):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for it in items:
            f.write(it if isinstance(it, str) else json.dumps(it, ensure_ascii=False))
            f.write("\n")


# ── watch_snapshot ───────────────────────────────────────────────────────────
def test_watch_snapshot_summary_and_bad_state():
    # 全缺失 → 空概览，仍然 ok
    empty = run_json("watch_snapshot.py", "--state", tmp("snap0/state.json"), "--history", tmp("snap0/hist.jsonl"))
    assert empty["ok"] is True and empty["state_exists"] is False and empty["history_exists"] is False, empty
    assert empty["target_count"] == 0 and empty["history_events"] == 0 and empty["history_skipped"] == 0, empty
    st = tmp("snap1/state.json"); hist = tmp("snap1/hist.jsonl")
    os.makedirs(os.path.dirname(st), exist_ok=True)
    json.dump({"version": 1, "updated": 1770000000, "targets": {
        "http://b/": {"last_run": 120, "last_status": 500, "last_ok": False, "interval_min": 10,
                      "fingerprint": {"status": 500, "sha256": "b" * 64, "title": "B", "server": "s", "length": 3}},
        "http://a/": {"last_run": 100, "last_status": 200, "last_ok": True, "interval_min": 5,
                      "fingerprint": {"status": 200, "length": 5, "sha256": "a" * 64, "title": "A", "server": "s"}},
    }}, open(st, "w", encoding="utf-8"))
    write_jsonl(hist, [
        {"ts": 1, "url": "http://a/", "ok": True, "status": 200, "changed": []},
        {"ts": 2, "url": "http://a/", "ok": True, "status": 200, "changed": []},
        "not json",
        '{"no_url": 1}',
        {"ts": 3, "url": "http://b/", "ok": False, "status": 500, "changed": ["status"]},
    ])
    j = run_json("watch_snapshot.py", "--state", st, "--history", hist)
    assert j["ok"] is True and j["action"] == "summary" and j["state_exists"] and j["history_exists"], j
    assert j["state_updated"] == 1770000000 and j["target_count"] == 2, j
    assert [t["url"] for t in j["targets"]] == ["http://a/", "http://b/"], j["targets"]
    a, b = j["targets"]
    assert a["sha256"] == "a" * 12 and a["last_status"] == 200 and a["last_ok"] is True and a["interval_min"] == 5, a
    assert a["fingerprint_fields"] == ["length", "server", "sha256", "status", "title"], a
    assert b["sha256"] == "b" * 12 and b["last_status"] == 500 and b["last_ok"] is False, b
    assert j["history_events"] == 3 and j["history_skipped"] == 2, j
    # 坏状态格式 → rc 2
    bad = tmp("snap_bad/state.json"); os.makedirs(os.path.dirname(bad), exist_ok=True)
    open(bad, "w", encoding="utf-8").write('{"targets": []}')
    je = run_json("watch_snapshot.py", "--state", bad, expect=2)
    assert je["ok"] is False and "状态文件" in je["error"], je


def test_watch_snapshot_reset_and_prune_history():
    st = tmp("snap2/state.json"); hist = tmp("snap2/hist.jsonl")
    os.makedirs(os.path.dirname(st), exist_ok=True)
    json.dump({"version": 1, "targets": {
        "http://a/": {"last_run": 1, "fingerprint": {"sha256": "x"}},
        "http://b/": {"last_run": 2, "fingerprint": {"sha256": "y"}},
    }}, open(st, "w", encoding="utf-8"))
    j = run_json("watch_snapshot.py", "--state", st, "--reset", "http://a/")
    assert j["action"] == "reset" and j["removed"] == "http://a/" and j["count"] == 1, j
    left = json.load(open(st, encoding="utf-8"))["targets"]
    assert list(left.keys()) == ["http://b/"], left
    # 再 reset 同一 URL → rc 2 ok false；缺状态文件 → rc 2
    je = run_json("watch_snapshot.py", "--state", st, "--reset", "http://a/", expect=2)
    assert je["ok"] is False, je
    je2 = run_json("watch_snapshot.py", "--state", tmp("snap2/nope.json"), "--reset", "http://a/", expect=2)
    assert je2["ok"] is False, je2
    # prune-history：6 条有效 + 2 条坏行，保留最近 3 条
    write_jsonl(hist, [{"ts": i, "url": "http://a/", "ok": True, "status": 200, "changed": []} for i in range(1, 7)] + ["bad1", "bad2"])
    jp = run_json("watch_snapshot.py", "--history", hist, "--prune-history", "--max-events", "3")
    assert jp["action"] == "prune_history" and jp["before"] == 6 and jp["kept"] == 3 and jp["removed"] == 3 and jp["skipped_lines"] == 2, jp
    kept = [json.loads(x) for x in open(hist, encoding="utf-8").read().strip().splitlines()]
    assert [e["ts"] for e in kept] == [4, 5, 6], kept
    # 幂等：再裁剪同样 3 条 → removed 0、内容不变
    jp2 = run_json("watch_snapshot.py", "--history", hist, "--prune-history", "--max-events", "3")
    assert jp2["before"] == 3 and jp2["removed"] == 0 and jp2["kept"] == 3, jp2
    # 非法 max-events / 缺历史 / 动作冲突 → rc 2
    for args in (["--history", hist, "--prune-history", "--max-events", "0"],
                 ["--history", hist, "--prune-history", "--max-events", "abc"],
                 ["--history", tmp("snap2/nope.jsonl"), "--prune-history", "--max-events", "2"],
                 ["--summary", "--prune-history", "--history", hist]):
        je = run_json("watch_snapshot.py", *args, expect=2)
        assert je["ok"] is False, (args, je)


# ── watch_trend ──────────────────────────────────────────────────────────────
def test_watch_trend_aggregation_trends_and_report_consistency():
    hist = tmp("trend/history.jsonl")
    events = [
        {"ts": 1, "url": "http://a/", "name": "A站", "ok": True, "status": 200, "ms": 10, "changed": []},
        {"ts": 2, "url": "http://a/", "name": "A站", "ok": True, "status": 200, "ms": 20, "changed": []},
        {"ts": 3, "url": "http://a/", "name": "A站", "ok": False, "status": 500, "ms": 30, "changed": ["sha256"]},
        {"ts": 4, "url": "http://a/", "name": "A站", "ok": True, "status": 200, "ms": 40, "changed": []},
        {"ts": 5, "url": "http://b/", "name": "", "ok": False, "status": 500, "ms": 5, "changed": []},
        {"ts": 6, "url": "http://b/", "name": "", "ok": True, "status": 200, "ms": 15, "changed": []},
        {"ts": 7, "url": "http://c/", "name": "C", "ok": True, "status": 200, "changed": []},
    ]
    write_jsonl(hist, events + ["garbage line", '{"no_url": true}'])
    j = run_json("watch_trend.py", "--history", hist)
    assert j["ok"] is True and j["events"] == 7 and j["skipped_lines"] == 2, j
    by = {t["url"]: t for t in j["targets"]}
    a = by["http://a/"]
    assert a["total"] == 4 and a["ok_count"] == 3 and a["fail_count"] == 1 and a["availability_pct"] == 75.0, a
    assert a["avg_ms"] == 25.0 and a["change_count"] == 1 and a["trend"] == "declining" and a["split_delta"] == -50.0, a
    assert a["status_sequence"] == [200, 200, 500, 200] and a["latest"] == {"ts": 4, "status": 200, "ok": True}, a
    assert a["name"] == "A站", a
    b = by["http://b/"]
    assert b["total"] == 2 and b["availability_pct"] == 50.0 and b["trend"] == "improving" and b["split_delta"] == 100.0, b  # 前半 [fail]=0% 后半 [ok]=100%
    assert b["avg_ms"] == 10.0 and b["name"] == "", b
    c = by["http://c/"]
    assert c["total"] == 1 and c["availability_pct"] == 100.0 and c["trend"] == "stable" and c["split_delta"] == 0.0, c
    # --last 2 只留最近 2 个状态码
    j2 = run_json("watch_trend.py", "--history", hist, "--last", "2")
    assert {t["url"]: t for t in j2["targets"]}["http://a/"]["status_sequence"] == [500, 200], j2
    # 与 watch_report 口径一致（total / availability_pct / changed_count）
    rep = run_json("watch_report.py", "--history", hist)
    rby = {t["url"]: t for t in rep["targets"]}
    for url in ("http://a/", "http://b/", "http://c/"):
        assert by[url]["total"] == rby[url]["total"], url
        assert by[url]["availability_pct"] == rby[url]["availability_pct"], url
        assert by[url]["change_count"] == rby[url]["changed_count"], url
    # 非法 --last / 缺历史 → rc 2
    assert run_json("watch_trend.py", "--history", hist, "--last", "0", expect=2)["ok"] is False
    assert run_json("watch_trend.py", "--history", tmp("trend/nope.jsonl"), expect=2)["ok"] is False


def test_watch_trend_pure_boundaries():
    sys.path.insert(0, AUTO)
    import watch_trend as T
    assert T.aggregate_trend([], 20) == []
    # 奇数条：half=1 → 前半 0%，后半 100% → improving +100.0
    evs = [{"url": "http://x/", "ok": False, "status": 500}, {"url": "http://x/", "ok": True, "status": 200},
           {"url": "http://x/", "ok": True, "status": 200}]
    t = T.aggregate_trend(evs, 20)[0]
    assert t["trend"] == "improving" and t["split_delta"] == 100.0 and t["availability_pct"] == 66.7, t
    # 对半可用率相等 → stable（[ok, fail] vs [ok, fail]）
    evs2 = [{"url": "http://x/", "ok": True, "status": 200}, {"url": "http://x/", "ok": False, "status": 500},
            {"url": "http://x/", "ok": True, "status": 200}, {"url": "http://x/", "ok": False, "status": 500}]
    t2 = T.aggregate_trend(evs2, 20)[0]
    assert t2["trend"] == "stable" and t2["split_delta"] == 0.0 and t2["availability_pct"] == 50.0, t2
    # 缺 ms/status 的容错
    t3 = T.aggregate_trend([{"url": "http://y/", "ok": False, "status": "oops", "changed": ["status"]}], 5)[0]
    assert t3["avg_ms"] == 0.0 and t3["status_sequence"] == [0] and t3["total"] == 1, t3


# ── watch_task ───────────────────────────────────────────────────────────────
def test_watch_task_generation_and_validation():
    wl = tmp("task/watchlist.json"); os.makedirs(os.path.dirname(wl), exist_ok=True)
    json.dump({"watchlist": [
        {"url": "http://127.0.0.1:8899/", "name": "本地靶场", "interval_min": 5, "expect_status": 200},
        {"url": "https://example.com/", "name": "", "interval_min": 15, "expect_status": None},
    ]}, open(wl, "w", encoding="utf-8"))
    j = run_json("watch_task.py", "--file", wl, "--every-min", "5")
    assert j["ok"] is True and j["every_min"] == 5 and j["target_count"] == 2, j
    assert "watch_run.py" in j["tick_cmd"] and "--due-only" in j["tick_cmd"] and wl in j["tick_cmd"], j["tick_cmd"]
    assert "watch_notify.py" in j["tick_cmd_notify"] and "--run-notify" in j["tick_cmd_notify"] and "--beep" in j["tick_cmd_notify"], j
    assert j["recommended_cmd"] == j["tick_cmd"], j
    assert j["windows_schtasks"].startswith("schtasks /Create /TN \"ctfkit-watch\"") and "/SC MINUTE /MO 5" in j["windows_schtasks"], j
    assert "/Query /TN \"ctfkit-watch\"" in j["windows_query"] and "/Delete /TN \"ctfkit-watch\" /F" in j["windows_delete"], j
    assert j["linux_cron"].startswith("*/5 * * * *") and "watch_run.py" in j["linux_cron"] and "watch_tick.log" in j["linux_cron"], j["linux_cron"]
    assert j["targets"][0]["name"] == "本地靶场" and j["targets"][0]["interval_min"] == 5 and j["targets"][1]["url"] == "https://example.com/", j["targets"]
    # --notify → 推荐命令带上通知
    jn = run_json("watch_task.py", "--file", wl, "--every-min", "1", "--notify")
    assert jn["recommended_cmd"] == jn["tick_cmd_notify"] and "/MO 1" in jn["windows_schtasks"], jn
    # 非法 --every-min / 缺清单 / 坏清单 → rc 2
    for bad_args in (["--file", wl, "--every-min", "0"], ["--file", wl, "--every-min", "1441"], ["--file", wl, "--every-min", "abc"],
                     ["--file", tmp("task/nope.json")]):
        je = run_json("watch_task.py", *bad_args, expect=2)
        assert je["ok"] is False, (bad_args, je)
    bad = tmp("task/bad.json"); open(bad, "w", encoding="utf-8").write("{}")
    assert run_json("watch_task.py", "--file", bad, expect=2)["ok"] is False


def test_watch_task_plan_pure_and_text_mode():
    sys.path.insert(0, AUTO)
    import watch_task as K
    p1 = K.build_plan("wl.json", "st.json", "h.jsonl", 3, notify=False)
    p2 = K.build_plan("wl.json", "st.json", "h.jsonl", 3, notify=True)
    assert p1["recommended_cmd"] == p1["tick_cmd"] and p2["recommended_cmd"] == p2["tick_cmd_notify"], (p1, p2)
    assert p1["tick_cmd"] in p2["tick_cmd_notify"] and "*_/3" not in p1["linux_cron"] and "*/3 * * * *" in p1["linux_cron"], p1
    wl = tmp("task/wl2.json"); os.makedirs(os.path.dirname(wl), exist_ok=True)
    json.dump({"watchlist": [{"url": "http://z/", "name": "Z", "interval_min": 2}]}, open(wl, "w", encoding="utf-8"))
    code, out, err = run("watch_task.py", "--file", wl, "--every-min", "2", "--notify", as_json=False)
    assert code == 0 and "[推荐每轮命令]" in out and "[Windows 创建]" in out and "[Linux cron]" in out and "http://z/" in out, (code, out[-400:], err)


# ── 公共模块 / 重构 / 集成 ───────────────────────────────────────────────────
def test_watch_common_and_refactor_invariants():
    sys.path.insert(0, AUTO)
    import _watch_common as C
    import watch_url as W
    # 去重标识：watch_url 的 probe/fingerprint 就是公共模块的同一对象
    assert W.probe is C.probe and W.fingerprint is C.fingerprint and W.FP_FIELDS == C.FP_FIELDS, "watch_url 应复用 _watch_common"
    for fn in ("watch_url.py", "watch_run.py", "watch_due.py", "watch_config.py", "watch_alert.py", "watch_diff.py",
               "watch_report.py", "watch_notify.py", "watch_compare.py"):
        src = open(os.path.join(AUTO, fn), encoding="utf-8").read()
        assert "import _watch_common as C" in src or "import _watch_common" in src, fn
    # split_terms：中英文逗号/分号/空白/换行 + 保序去重
    assert C.split_terms("a, b，c;d；e\nf  a") == ["a", "b", "c", "d", "e", "f"], C.split_terms("a, b，c;d；e\nf  a")
    assert C.split_terms(" , ; ") == []
    # validate_http_url
    assert C.validate_http_url("http://127.0.0.1:8899/")[0] is True
    assert C.validate_http_url("https://x/y")[0] is True
    assert C.validate_http_url("ftp://x")[0] is False and C.validate_http_url("not a url")[0] is False
    # extract_title bytes / str
    assert C.extract_title(b"<html><TITLE> Hello \n World </TITLE>") == "Hello World"
    assert C.extract_title("<title>abc</title>") == "abc" and C.extract_title(b"") == "" and C.extract_title(b"<p>no</p>") == ""
    # save_json_atomic：嵌套目录自动建、无 .tmp 残留、可读回
    jp = tmp("common/deep/obj.json")
    C.save_json_atomic(jp, {"k": "中文", "n": [1, 2]})
    assert json.load(open(jp, encoding="utf-8")) == {"k": "中文", "n": [1, 2]}
    assert not os.path.exists(jp + ".tmp")
    assert C.load_json(jp)["k"] == "中文"
    assert C.load_json(tmp("common/missing.json"), required=False) is None
    try:
        C.load_json(tmp("common/missing.json"))
        raise AssertionError("required=True 应抛 ValueError")
    except ValueError:
        pass
    # probe 本地服务（走公共 fetch）
    r = C.probe(BASE + "/", timeout=3)
    assert r["ok"] is True and r["status"] == 200 and r["title"] == "R27" and r["server"] == "R27Srv", r
    assert len(r["sha256"]) == 64 and r["length"] > 0 and r["error"] == "", r
    rh = C.probe(BASE + "/", timeout=3, method="HEAD")
    assert rh["ok"] is True and rh["title"] == "" and rh["status"] == 200, rh
    rb = C.probe("zzz", timeout=1)
    assert rb["ok"] is False and rb["status"] == 0 and rb["error"] != "", rb
    r404 = C.probe(BASE + "/missing", timeout=3)
    assert r404["ok"] is False and r404["status"] == 404 and r404["error"] == "", r404
    # load_history 坏行
    hp = tmp("common/h.jsonl"); write_jsonl(hp, [{"url": "http://x/"}, "oops", '{"x":1}', "\n"])
    evs, sk = C.load_history(hp)
    assert len(evs) == 1 and sk == 2, (evs, sk)


def test_watch_run_and_snapshot_reset_integration():
    wl = tmp("int/watchlist.json"); os.makedirs(os.path.dirname(wl), exist_ok=True)
    url = BASE + "/"
    json.dump({"watchlist": [{"url": url, "name": "首页", "interval_min": 5}]}, open(wl, "w", encoding="utf-8"))
    st, hist = tmp("int/state.json"), tmp("int/history.jsonl")
    j1 = run_json("watch_run.py", "--file", wl, "--state", st, "--history", hist, "--now", "1000")
    assert j1["checked"] == 1 and j1["results"][0]["first"] is True and j1["changed_count"] == 0, j1
    STATE["page"] = "<html><head><title>R27</title></head><body>v2 changed</body></html>"
    j2 = run_json("watch_run.py", "--file", wl, "--state", st, "--history", hist, "--now", "2000")
    assert j2["changed_count"] == 1 and "sha256" in j2["results"][0]["changed"], j2
    # reset 基线
    jr = run_json("watch_snapshot.py", "--state", st, "--reset", url)
    assert jr["count"] == 0, jr
    assert json.load(open(st, encoding="utf-8"))["targets"] == {}
    # 再跑 → first=true 重新建基线，不误报变更
    j3 = run_json("watch_run.py", "--file", wl, "--state", st, "--history", hist, "--now", "3000")
    assert j3["checked"] == 1 and j3["results"][0]["first"] is True and j3["changed_count"] == 0, j3
    # 再改内容 → 又检测到变更
    STATE["page"] = "<html><head><title>R27</title></head><body>v3 again</body></html>"
    j4 = run_json("watch_run.py", "--file", wl, "--state", st, "--history", hist, "--now", "4000")
    assert j4["changed_count"] == 1, j4
    # snapshot summary 显示 4 条历史事件 + 1 个状态目标
    js = run_json("watch_snapshot.py", "--state", st, "--history", hist)
    assert js["history_events"] == 4 and js["target_count"] == 1 and js["targets"][0]["last_status"] == 200, js
    # trend 与 report 看到同一份历史
    jt = run_json("watch_trend.py", "--history", hist)
    assert jt["events"] == 4 and jt["targets"][0]["total"] == 4 and jt["targets"][0]["change_count"] == 2, jt


# ── 乱传参不吐 Traceback ─────────────────────────────────────────────────────
def test_r27_scripts_junk_args_no_traceback():
    scripts = ["watch_snapshot.py", "watch_trend.py", "watch_task.py"]
    junk_cases = [
        [], ["--bogus"], ["--reset", "http://nope/"], ["--prune-history"], ["--prune-history", "--max-events", "0"],
        ["--max-events", "abc"], ["--history", tmp("nope/h.jsonl")], ["--history", tmp("nope/h.jsonl"), "--prune-history"],
        ["--file", tmp("nope/wl.json")], ["--every-min", "0"], ["--every-min", "abc"], ["--last", "0"], ["--last", "x"],
        ["--summary", "--prune-history"], ["--state", TMP],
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