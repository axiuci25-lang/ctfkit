#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_automation2_tools.py — 第 9 轮 automation 扩充 10 个脚本行为测试。
覆盖：pipeline_resume / pipeline_parallel / http_batch / lab_smoke / dir_bust /
      win_windows / win_wait_window / win_click / report_compare / triage
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
TMP = tempfile.mkdtemp(prefix="ctfkit-auto2-")


def run(script, *args, timeout=180):
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0, timeout=180):
    code, out, err = run(script, *args, "--json", timeout=timeout)
    assert code == expect, (script, args, code, out[-300:], err[-300:])
    return json.loads(out)


def tmp(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, code, body):
        # 本机回环怪癖：一条连接只有第一次 write 的数据能到达客户端 → 头+体拼成一次 write
        phrase = {200: b"OK", 403: b"Forbidden", 404: b"Not Found"}.get(code, b"OK")
        head = (b"HTTP/1.0 " + str(code).encode() + b" " + phrase + b"\r\nContent-Length: " +
                str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n")
        self.wfile.write(head + body)
        self.close_connection = True

    def do_GET(self):
        path = self.path.split("?")[0]
        routes = {"/a": (200, b"AAAA"), "/b": (200, b"BB"), "/admin": (200, b"secret"), "/secret": (403, b"no")}
        code, body = routes.get(path, (404, b"not found"))
        self._reply(code, body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(n)
        self._reply(200, b"OK")


def start_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def test_auto2_pipeline_resume():
    st = tmp("resume/state.json")
    sample = tmp("resume/later.bin")
    # 注意：步骤串用 shlex 拆（posix 规则反斜杠是转义），Windows 路径要写成正斜杠或加引号
    steps = "ai_llm_top10_checklist --action list ; misc_file_magic --file %s" % sample.replace("\\", "/")
    j = run_json("automation/pipeline_resume.py", "--steps", steps, "--state", st, expect=1)
    assert j["ok"] is False and j["completed"] is False and j["executed"] == 2, j
    assert j["steps"][0]["exit"] == 0 and j["steps"][0]["skipped"] is False, j["steps"]
    assert j["steps"][1]["exit"] == 2, j["steps"]
    assert os.path.isfile(st), "失败后状态文件应保留进度"
    open(sample, "wb").write(b"hello world text")
    j2 = run_json("automation/pipeline_resume.py", "--steps", steps, "--state", st)
    assert j2["ok"] is True and j2["completed"] is True and j2["executed"] == 1 and j2["passed"] == 2, j2
    assert j2["steps"][0]["skipped"] is True and j2["steps"][1]["skipped"] is False and j2["steps"][1]["exit"] == 0, j2["steps"]
    assert not os.path.exists(st), "全部完成后应清掉状态文件"


def test_auto2_pipeline_parallel():
    j = run_json("automation/pipeline_parallel.py", "--workers", "2", "--steps",
                 "ai_llm_top10_checklist --action list ; ai_prompt_injection_lab --mode suite")
    assert j["ok"] is True and j["passed"] == 2 and j["total"] == 2, j
    assert [s["step"] for s in j["steps"]] == [1, 2] and all(s["exit"] == 0 for s in j["steps"]), j["steps"]
    j2 = run_json("automation/pipeline_parallel.py", "--steps", "no_such_tool_zz ; ai_llm_top10_checklist --action list", expect=1)
    assert j2["ok"] is False and j2["steps"][0]["exit"] == -2 and j2["passed"] == 1, j2


def test_auto2_http_batch():
    srv, base = start_server()
    try:
        urls = "%s/a\n%s/b\n%s/nope" % (base, base, base)
        j = run_json("automation/http_batch.py", "--urls", urls, "--workers", "2")
        assert j["ok"] is True and j["total"] == 3 and j["error_count"] == 0, j
        assert j["status_counts"] == {"200": 2, "404": 1}, j["status_counts"]
        assert j["lengths"] == [2, 4, 9], j["lengths"]
        j2 = run_json("automation/http_batch.py", "--urls", "%s/a\nPOST %s/a" % (base, base), "--body", "x=1")
        assert [r["method"] for r in j2["rows"]] == ["GET", "POST"] and all(r["status"] == 200 for r in j2["rows"]), j2["rows"]
        code, out, _ = run("automation/http_batch.py", "--urls", "# only comment", "--json")
        assert code == 2 and json.loads(out)["ok"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_auto2_lab_smoke():
    srv, base = start_server()
    try:
        j = run_json("automation/lab_smoke.py", "--base", base, "--paths", "/a,/nope", expect=1)
        assert j["ok"] is False and j["ok_count"] == 1 and j["total"] == 2, j
        assert j["checks"][0]["status"] == 200 and j["checks"][0]["ok"] is True, j["checks"]
        assert j["checks"][1]["status"] == 404 and j["checks"][1]["ok"] is False, j["checks"]
        j2 = run_json("automation/lab_smoke.py", "--base", base, "--paths", "/a,/b")
        assert j2["ok"] is True and j2["ok_count"] == 2, j2
    finally:
        srv.shutdown()
        srv.server_close()


def test_auto2_dir_bust():
    srv, base = start_server()
    try:
        j = run_json("automation/dir_bust.py", "--url", base, "--words", "admin,abc")
        assert j["ok"] is True and j["scanned"] == 2 and j["hit_count"] == 1, j
        assert j["hits"][0]["word"] == "admin" and j["hits"][0]["status"] == 200, j["hits"]
        wl = tmp("bust/words.txt")
        open(wl, "w", encoding="utf-8").write("# comment\nadmin\nzzz\nsecret\n")
        j2 = run_json("automation/dir_bust.py", "--url", base, "--wordlist", wl)
        assert j2["scanned"] == 3 and j2["hit_count"] == 2, j2
        assert sorted(h["word"] for h in j2["hits"]) == ["admin", "secret"], j2["hits"]
        code, out, _ = run("automation/dir_bust.py", "--url", base, "--json", "--no-builtin")
        assert code == 2 and json.loads(out)["ok"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_auto2_win_windows_and_wait():
    j = run_json("automation/win_windows.py")
    assert j["ok"] is True and isinstance(j["windows"], list), j
    for w in j["windows"][:3]:
        assert set(w) == {"hwnd", "title", "pid", "visible", "rect"} and len(w["rect"]) == 4, w
    j0 = run_json("automation/win_windows.py", "--filter", "__no_such_window_title_zz__")
    assert j0["count"] == 0 and j0["windows"] == [], j0
    jx = run_json("automation/win_wait_window.py", "--title", "__no_such_window_zz__", "--action", "exists", expect=1)
    assert jx["ok"] is False and jx["matched"] == [] and jx["timed_out"] is False, jx
    jw = run_json("automation/win_wait_window.py", "--title", "__no_such_window_zz__", "--action", "wait",
                  "--timeout", "0.5", "--interval", "0.1", expect=1)
    assert jw["ok"] is False and jw["timed_out"] is True and jw["waited_s"] >= 0.4, jw


def test_auto2_win_click_dry_run():
    j = run_json("automation/win_click.py", "--dry-run", "--steps",
                 "click 600,400; wait 300; type Hi; key enter; wheel -120; move 10,20")
    assert j["ok"] is True and j["dry_run"] is True and j["steps"] == 6 and j["executed"] == 0, j
    acts = [p["act"] for p in j["plan"]]
    assert acts == ["click", "wait", "type", "key", "wheel", "move"], acts
    assert j["plan"][0]["x"] == 600 and j["plan"][0]["y"] == 400 and j["plan"][2]["text"] == "Hi", j["plan"]
    assert j["plan"][3]["vk"] == 13 and j["plan"][4]["delta"] == -120, j["plan"]
    code, out, _ = run("automation/win_click.py", "--dry-run", "--steps", "click abc", "--json")
    assert code == 2 and json.loads(out)["ok"] is False
    code, out, _ = run("automation/win_click.py", "--dry-run", "--steps", "key nosuchkey", "--json")
    assert code == 2


def test_auto2_report_compare():
    bd = tmp("cmp/before"); ad = tmp("cmp/after")
    def mk(root, rid, tool, exit_code, timed_out, ms):
        d = os.path.join(root, rid); os.makedirs(d, exist_ok=True)
        json.dump({"run_id": rid, "tool_id": tool, "args": [], "exit_code": exit_code, "timed_out": timed_out,
                   "duration_ms": ms, "started_at": 1797480000000}, open(os.path.join(d, "meta.json"), "w", encoding="utf-8"))
    mk(bd, "run-1", "misc_file_magic", 0, False, 50)
    mk(bd, "run-2", "flag_hunt", 1, False, 80)
    mk(ad, "run-1", "misc_file_magic", 0, False, 45)
    mk(ad, "run-2", "flag_hunt", 0, False, 70)
    mk(ad, "run-3", "misc_png_chunk", 124, True, 5000)
    j = run_json("automation/report_compare.py", "--before", bd, "--after", ad)
    assert j["ok"] is True, j
    sb, sa = j["summary_before"], j["summary_after"]
    assert (sb["total"], sb["ok"], sb["fail"], sb["timeout"]) == (2, 1, 1, 0), sb
    assert (sa["total"], sa["ok"], sa["fail"], sa["timeout"]) == (3, 2, 0, 1), sa
    assert [r["run_id"] for r in j["new_runs"]] == ["run-3"] and j["removed_runs"] == [], j
    assert j["status_changed"] == [{"run_id": "run-2", "tool": "flag_hunt", "from": "fail", "to": "ok"}], j["status_changed"]
    tc = {t["tool"]: t for t in j["tools_changed"]}
    assert tc["misc_png_chunk"]["delta"] == 1 and "misc_file_magic" not in tc, tc
    code, out, _ = run("automation/report_compare.py", "--before", bd, "--after", tmp("cmp/nope"), "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_auto2_triage():
    j = run_json("automation/triage.py", "--text", "题目给了一个 rsa 的 n e 和密文，还有 base64 编码的输出")
    assert j["category"] == "crypto" and j["confidence"] == 1.0 and "rsa" in j["evidence"], j
    assert j["recommend"] and all(r["id"].startswith("crypto_") for r in j["recommend"]), j["recommend"]
    j2 = run_json("automation/triage.py", "--text", "给了一个 pcap 流量包，里面像有隐写和图片 exif")
    assert j2["category"] == "misc", j2
    j3 = run_json("automation/triage.py", "--text", "zzz qqq nothing here")
    assert j3["category"] == "unknown" and j3["confidence"] == 0.0 and j3["recommend"] == [], j3
    rd = tmp("triage/runs")
    for rid, tid in (("run-1", "misc_file_magic"), ("run-2", "flag_hunt")):
        d = os.path.join(rd, rid); os.makedirs(d, exist_ok=True)
        json.dump({"run_id": rid, "tool_id": tid}, open(os.path.join(d, "meta.json"), "w", encoding="utf-8"))
    jr = run_json("automation/triage.py", "--runs", rd)
    assert jr["mode"] == "runs" and jr["total"] == 2 and jr["by_category"] == {"misc": 1, "web": 1}, jr
    code, out, _ = run("automation/triage.py", "--json")
    assert code == 2 and json.loads(out)["ok"] is False


def test_auto2_scripts_help():
    for s in ("pipeline_resume", "pipeline_parallel", "http_batch", "lab_smoke", "dir_bust",
              "win_windows", "win_wait_window", "win_click", "report_compare", "triage"):
        code, out, err = run("automation/%s.py" % s, "--help")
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