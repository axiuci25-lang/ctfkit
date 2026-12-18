#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r39_mistakes.py — 第 39 轮（v1.9.0）：靶场错题本。

规则：错误提交（带 challenge_id 记该关 / 不带记「未归因」）+ 打开题解页（同一关 5 分钟冷却），
同权计分 score = wrong + guide_views；排序 (-score, -wrong, id)；进度清空同时清空错题本。
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
LAB = os.path.join(SCRIPTS, "web", "lab", "vuln_lab.py")
TMP = tempfile.mkdtemp(prefix="ctfkit-r39-")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Lab:
    def __init__(self, tag, mistakes_seed=None):
        self.port = free_port()
        self.base = "http://127.0.0.1:%d" % self.port
        self.progress_file = os.path.join(TMP, tag + "_progress.json")
        self.mistakes_file = os.path.join(TMP, tag + "_mistakes.json")
        if mistakes_seed is not None:
            open(self.mistakes_file, "w", encoding="utf-8").write(mistakes_seed)
        self.proc = subprocess.Popen(
            [sys.executable, LAB, "--port", str(self.port), "--progress-file", self.progress_file,
             "--mistakes-file", self.mistakes_file],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=ROOT)
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                self.get("/challenges", parse=False)
                return
            except Exception:
                if self.proc.poll() is not None:
                    raise AssertionError("lab exited early: %r" % (self.proc.stdout.read()[:500],))
                time.sleep(0.15)
        raise AssertionError("lab did not start")

    def _req(self, method, path, body=None, timeout=8):
        data = None
        headers = {}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")

    def get(self, path, parse=True):
        code, txt = self._req("GET", path)
        return (code, json.loads(txt) if parse else txt) if parse else (code, txt)

    def getj(self, path):
        code, d = self.get(path)
        assert code == 200, (path, code, d)
        return d

    def post(self, path, body):
        code, txt = self._req("POST", path, body)
        return code, json.loads(txt)

    def stop(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass


def test_wrong_submit_attribution_and_unattributed():
    lab = Lab("attr")
    try:
        # 未带 challenge_id → 未归因
        code, d = lab.post("/api/submit", {"flag": "flag{definitely_wrong}"})
        assert code == 200 and d["ok"] is False and d["status"] == "wrong"
        assert d["mistake"] == {"attributed": False, "unattributed_wrong": 1}, d
        assert "未归因" in d["message"]
        m = lab.getj("/api/mistakes")
        assert m["tracked"] == 0 and m["unattributed_wrong"] == 1
        # 带 challenge_id → 记到该关
        code, d2 = lab.post("/api/submit", {"flag": "badflag", "challenge_id": "headers"})
        assert d2["mistake"] == {"attributed": True, "challenge_id": "headers"}, d2
        assert "错题 +1" in d2["message"]
        lab.post("/api/submit", {"flag": "badflag2", "challenge_id": "headers"})
        m = lab.getj("/api/mistakes")
        assert m["tracked"] == 1 and m["unattributed_wrong"] == 1
        it = m["items"][0]
        assert it["id"] == "headers" and it["wrong"] == 2 and it["guide_views"] == 0 and it["score"] == 2, it
        # 非法 challenge_id → 400 且不记账
        code, bad = lab.post("/api/submit", {"flag": "x", "challenge_id": "nope_xyz"})
        assert code == 400 and bad.get("status") == "bad_challenge_id", (code, bad)
        # 空 flag 即使带 cid 也不记账
        code, empty = lab.post("/api/submit", {"flag": "   ", "challenge_id": "headers"})
        assert code == 200 and empty.get("status") == "empty"
        assert lab.getj("/api/mistakes")["items"][0]["wrong"] == 2
        # 正确 flag 不计错题
        code, ok = lab.post("/api/submit", {"flag": "flag{look_at_headers}", "challenge_id": "headers"})
        assert ok["ok"] is True and ok["challenge_id"] == "headers"
        m = lab.getj("/api/mistakes")
        assert m["items"][0]["wrong"] == 2 and m["items"][0]["done"] is True, m
    finally:
        lab.stop()


def test_guide_view_json_exempt_and_cooldown():
    lab = Lab("guide")
    try:
        # ?format=json 不计
        lab.get("/guide/headers?format=json")
        assert lab.getj("/api/mistakes")["tracked"] == 0
        # HTML 题解页计 1 次
        code, html = lab.get("/guide/headers", parse=False)
        assert code == 200 and "知识点" in html
        m = lab.getj("/api/mistakes")
        assert m["items"][0]["id"] == "headers" and m["items"][0]["guide_views"] == 1, m
        # 5 分钟内刷新不重复计
        lab.get("/guide/headers", parse=False)
        lab.get("/guide/headers", parse=False)
        assert lab.getj("/api/mistakes")["items"][0]["guide_views"] == 1
        # 不存在的题解不记
        lab.get("/guide/nope_zzz", parse=False)
        assert lab.getj("/api/mistakes")["tracked"] == 1
    finally:
        lab.stop()
    # 冷却已过（文件里 last_guide_at = now - 301）→ 再打开应 +1 到 2
    seed = json.dumps({"version": 1, "unattributed_wrong": 0, "items": {
        "headers": {"wrong": 0, "guide_views": 1, "last_wrong_at": 0.0, "last_guide_at": time.time() - 301}}})
    lab2 = Lab("guide2", mistakes_seed=seed)
    try:
        lab2.get("/guide/headers", parse=False)
        it = lab2.getj("/api/mistakes")["items"][0]
        assert it["guide_views"] == 2 and it["score"] == 2, it
        # 紧接着再刷新又进入冷却，不加
        lab2.get("/guide/headers", parse=False)
        assert lab2.getj("/api/mistakes")["items"][0]["guide_views"] == 2
    finally:
        lab2.stop()


def test_ranking_equal_weight_and_tiebreak():
    now = time.time()
    seed = json.dumps({"version": 1, "unattributed_wrong": 2, "items": {
        "headers": {"wrong": 1, "guide_views": 1, "last_wrong_at": now, "last_guide_at": now},
        "cookie": {"wrong": 2, "guide_views": 0, "last_wrong_at": now, "last_guide_at": 0},
        "robots": {"wrong": 0, "guide_views": 2, "last_wrong_at": 0, "last_guide_at": now},
        "comment": {"wrong": 0, "guide_views": 1, "last_wrong_at": 0, "last_guide_at": now},
        "source": {"wrong": 1, "guide_views": 0, "last_wrong_at": now, "last_guide_at": 0},
        "method": {"wrong": 0, "guide_views": 0, "last_wrong_at": 0, "last_guide_at": 0},
        "ghost_invalid_id": {"wrong": 99, "guide_views": 99, "last_wrong_at": 0, "last_guide_at": 0},
    }})
    lab = Lab("rank", mistakes_seed=seed)
    try:
        m = lab.getj("/api/mistakes")
        assert m["tracked"] == 5, m  # method(0/0) 与非法 id 均不出现
        assert m["unattributed_wrong"] == 2
        # 同权：score = wrong + guide_views；同分先比 wrong 多，再按 id 升序
        assert [x["id"] for x in m["items"]] == ["cookie", "headers", "robots", "source", "comment"], m["items"]
        assert [x["score"] for x in m["items"]] == [2, 2, 2, 1, 1]
        assert len(m["top"]) == 5
        for x in m["items"]:
            assert x["score"] == x["wrong"] + x["guide_views"]
    finally:
        lab.stop()


def test_persistence_restart_and_corrupt_file():
    lab = Lab("persist")
    try:
        lab.post("/api/submit", {"flag": "bad", "challenge_id": "headers"})
        lab.post("/api/submit", {"flag": "bad2"})
        lab.get("/guide/headers", parse=False)
        path = lab.mistakes_file
        assert os.path.isfile(path) and not os.path.exists(path + ".tmp")
        raw = json.load(open(path, encoding="utf-8"))
        assert raw["version"] == 1 and raw["items"]["headers"]["wrong"] == 1
        assert raw["items"]["headers"]["guide_views"] == 1 and raw["unattributed_wrong"] == 1
    finally:
        lab.stop()
    # 重启后同一文件恢复
    port = free_port()
    base = "http://127.0.0.1:%d" % port
    proc = subprocess.Popen([sys.executable, LAB, "--port", str(port), "--progress-file", lab.progress_file,
                             "--mistakes-file", lab.mistakes_file], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=ROOT)
    try:
        for _ in range(80):
            try:
                with urllib.request.urlopen(base + "/api/mistakes", timeout=2) as r:
                    m = json.loads(r.read().decode("utf-8"))
                break
            except Exception:
                time.sleep(0.15)
        assert m["tracked"] == 1 and m["unattributed_wrong"] == 1
        assert m["items"][0]["id"] == "headers" and m["items"][0]["wrong"] == 1 and m["items"][0]["guide_views"] == 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
    # 坏文件 / 非 dict / 字段类型错：不崩，从空错题本开始
    for i, garbage in enumerate(["{broken json", "[]", '{"items": "x", "unattributed_wrong": "zzz"}']):
        lab2 = Lab("bad%d" % i, mistakes_seed=garbage)
        try:
            m = lab2.getj("/api/mistakes")
            assert m["ok"] is True and m["tracked"] == 0 and m["unattributed_wrong"] == 0, m
            code, d = lab2.post("/api/submit", {"flag": "bad", "challenge_id": "headers"})
            assert d["ok"] is False and d["mistake"]["attributed"] is True
            assert lab2.getj("/api/mistakes")["items"][0]["wrong"] == 1
        finally:
            lab2.stop()


def test_clear_progress_resets_mistakes_and_reset_endpoints():
    lab = Lab("reset")
    try:
        # 先正确提交一个 flag（计入进度），再制造错题
        lab.post("/api/submit", {"flag": "flag{look_at_headers}", "challenge_id": "headers"})
        lab.post("/api/submit", {"flag": "bad", "challenge_id": "headers"})
        lab.post("/api/submit", {"flag": "bad2"})
        assert lab.getj("/api/mistakes")["tracked"] == 1
        # 清空进度（done=[]）→ 同时清空错题本
        code, pl = lab.post("/api/progress", {"done": []})
        assert code == 200 and pl["mistakes_reset"] is True and pl["count"] == 0
        m = lab.getj("/api/mistakes")
        assert m["tracked"] == 0 and m["unattributed_wrong"] == 0, m
        # 只清错题本：API
        lab.post("/api/submit", {"flag": "bad", "challenge_id": "cookie"})
        assert lab.getj("/api/mistakes")["tracked"] == 1
        code, m2 = lab.post("/api/mistakes/reset", {})
        assert code == 200 and m2["tracked"] == 0
        # 只清错题本：HTML 表单 POST /mistakes/reset
        lab.post("/api/submit", {"flag": "bad", "challenge_id": "cookie"})
        code, html = lab._req("POST", "/mistakes/reset", {})
        assert code == 200 and "错题本" in html and lab.getj("/api/mistakes")["tracked"] == 0
        # 非空 done 同步不应清错题本
        lab.post("/api/submit", {"flag": "bad", "challenge_id": "headers"})
        code, pl2 = lab.post("/api/progress", {"done": ["headers"]})
        assert pl2["mistakes_reset"] is False and pl2["count"] == 1
        assert lab.getj("/api/mistakes")["tracked"] == 1
    finally:
        lab.stop()


def test_pages_render_mistakes():
    lab = Lab("page")
    try:
        lab.post("/api/submit", {"flag": "bad", "challenge_id": "headers"})
        lab.post("/api/submit", {"flag": "bad2"})
        lab.get("/guide/headers", parse=False)
        code, prog = lab.get("/progress", parse=False)
        assert code == 200 and "卡关排行" in prog and "headers" in prog and "未归因" in prog
        code, mis = lab.get("/mistakes", parse=False)
        assert code == 200
        for needle in ("错题本", "错题 × 1 + 看题解 × 1", "最常卡的 5 关", "headers", "未归因错误提交", "/mistakes/reset"):
            assert needle in mis, needle
    finally:
        lab.stop()


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn(); passed += 1; print("PASS  %s" % name)
        except Exception as e:
            import traceback
            failed.append((name, e)); print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
            traceback.print_exc()
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())