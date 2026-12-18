#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r28_watch_recipes.py — 第 28 轮：定时巡检 2 个一键配方（watch_url_triage / watch_full_triage）列表与真跑测试。

用本地可改内容 http.server（单次 write 响应，适配本机回环怪癖）验证：
  * recipe_list 共 23 个配方，新增 2 个字段正确（category=automation / vars=[url] / 步数 4、3）；
  * watch_url_triage：加清单 → 到期判定 → 跑巡检写状态/历史 → 出报告，4 步全 0；立刻再跑一次被 --due-only 跳过仍成功；
  * watch_full_triage：告警 → 响应体 diff 首次建基线 → 快照概览，3 步全 0；内容不变再跑成功；改内容后第 2 步 diff exit 1 → 配方失败 stops；
  * 缺变量 url → recipe_run 退出 2 且 missing 含 url。
配方默认文件（watch_triage_*.json/jsonl、watch_body_triage.txt）写在 ctfkit 根目录，测试前后清理。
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
TMP = tempfile.mkdtemp(prefix="ctfkit-r28-rec-")
STATE = {"page": "<html><head><title>R28Recipe</title></head><body>flag{recipe_demo} welcome</body></html>"}
ROOT_TEMP = ["watch_triage_list.json", "watch_triage_state.json", "watch_triage_history.jsonl", "watch_body_triage.txt"]


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        body = STATE["page"].encode("utf-8") if p == "/" else b"nf"
        status = 200 if p == "/" else 404
        hdr = ("HTTP/1.0 %d OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nServer: R28Srv\r\nConnection: close\r\n\r\n"
               % (status, len(body))).encode("utf-8")
        self.wfile.write(hdr + body)
        self.close_connection = True


httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:%d" % httpd.server_address[1]


def clean_root_temp():
    for n in ROOT_TEMP:
        p = os.path.join(ROOT, n)
        if os.path.exists(p):
            os.remove(p)


def run_script(rel, *args, timeout=90, as_json=True):
    cmd = [sys.executable, os.path.join(SCRIPTS, rel)] + list(args) + (["--json"] if as_json else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(rel, *args, expect=0, timeout=90):
    code, out, err = run_script(rel, *args, timeout=timeout)
    assert code == expect, (rel, args, code, out[-400:], err[-400:])
    j = json.loads(out)
    if code != 0:
        assert j.get("ok") is False, j
    return j


def test_recipe_list_includes_watch_recipes():
    j = run_json("automation/recipe_list.py")
    assert j["ok"] is True and j["count"] == 23 and j["bad"] == [], (j["count"], j["bad"])
    by = {r["name"]: r for r in j["recipes"]}
    assert "watch_url_triage" in by and "watch_full_triage" in by, sorted(by)
    a, b = by["watch_url_triage"], by["watch_full_triage"]
    assert a["category"] == "automation" and b["category"] == "automation", (a, b)
    assert a["vars"] == ["url"] and b["vars"] == ["url"], (a, b)
    assert a["steps"] == 4 and b["steps"] == 3, (a, b)
    for r in (a, b):
        assert r["title"] and r["desc"] and r["file"].endswith(".json"), r


def test_watch_url_triage_real_run_and_due_skip():
    clean_root_temp()
    try:
        j = run_json("automation/recipe_run.py", "--recipe", "watch_url_triage", "--vars", "url=%s/" % BASE)
        assert j["ok"] is True and j["passed"] == 4 and j["total"] == 4 and j["recipe"] == "watch_url_triage", j
        tools = [s["tool"] for s in j["steps"]]
        assert tools == ["auto_watch_config", "auto_watch_due", "auto_watch_run", "auto_watch_report"], tools
        assert all(s["exit"] == 0 for s in j["steps"]), j["steps"]
        for n in ("watch_triage_list.json", "watch_triage_state.json", "watch_triage_history.jsonl"):
            assert os.path.isfile(os.path.join(ROOT, n)), n
        hist = [json.loads(x) for x in open(os.path.join(ROOT, "watch_triage_history.jsonl"), encoding="utf-8").read().strip().splitlines()]
        assert len(hist) == 1 and hist[0]["first"] is True and hist[0]["ok"] is True, hist
        # 立刻再跑：interval 5 分钟内 --due-only 全跳过，各步仍 exit 0 → 配方 ok，历史不增
        j2 = run_json("automation/recipe_run.py", "--recipe", "watch_url_triage", "--vars", "url=%s/" % BASE)
        assert j2["ok"] is True and j2["passed"] == 4, j2
        hist2 = [json.loads(x) for x in open(os.path.join(ROOT, "watch_triage_history.jsonl"), encoding="utf-8").read().strip().splitlines()]
        assert len(hist2) == 1, len(hist2)
    finally:
        clean_root_temp()


def test_watch_full_triage_real_run_and_change_stop():
    clean_root_temp()
    try:
        old = STATE["page"]
        j = run_json("automation/recipe_run.py", "--recipe", "watch_full_triage", "--vars", "url=%s/" % BASE)
        assert j["ok"] is True and j["passed"] == 3 and j["total"] == 3, j
        assert [s["tool"] for s in j["steps"]] == ["auto_watch_alert", "auto_watch_diff", "auto_watch_snapshot"], j["steps"]
        assert os.path.isfile(os.path.join(ROOT, "watch_body_triage.txt")), "watch_diff 应写响应体基线"
        # 内容没变 → 三步仍成功
        j2 = run_json("automation/recipe_run.py", "--recipe", "watch_full_triage", "--vars", "url=%s/" % BASE)
        assert j2["ok"] is True and j2["passed"] == 3, j2
        # 改内容 → 第 2 步 watch_diff exit 1 → 配方失败并停在第 3 步前（passed 1? 实际第 1 步 exit0，第 2 步 exit1 → passed=1, total=2 条记录）
        STATE["page"] = old.replace("welcome", "changed content")
        j3 = run_json("automation/recipe_run.py", "--recipe", "watch_full_triage", "--vars", "url=%s/" % BASE, expect=1)
        assert j3["ok"] is False and j3["steps"][0]["exit"] == 0 and j3["steps"][1]["tool"] == "auto_watch_diff" and j3["steps"][1]["exit"] == 1, j3
        assert len(j3["steps"]) == 2 and j3["passed"] == 1, j3  # 第 2 步失败即停止，第 3 步未执行
        STATE["page"] = old
    finally:
        clean_root_temp()


def test_watch_recipes_missing_var_rc2():
    for rec in ("watch_url_triage", "watch_full_triage"):
        code, out, err = run_script("automation/recipe_run.py", "--recipe", rec)
        assert code == 2, (rec, code, out[-300:])
        j = json.loads(out)
        assert j["ok"] is False and j.get("missing") == ["url"], (rec, j)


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