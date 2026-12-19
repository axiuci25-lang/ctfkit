#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r33_persistence.py — 第 33 轮（v1.4.0）：靶场学习进度持久化（重启不丢）测试。

覆盖：
  * 提交 flag / 同步进度写入 lab_progress.json（原子写，不留 .tmp）；
  * 靶场重启（新端口/新进程）后 /api/progress 与 /progress 仍保留已完成关卡（提交增加也持久）；
  * 清空进度（POST done=[]）重启后仍为 0；
  * 损坏的进度文件 / 未知关卡 id / 非字符串条目：启动容错（不崩溃），只加载合法关卡 id。
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "scripts", "web", "lab", "vuln_lab.py")
TMP = tempfile.mkdtemp(prefix="ctfkit-r33-persist-")


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Lab:
    def __init__(self, progress_file):
        self.progress_file = progress_file
        self.port = free_port()
        self.base = "http://127.0.0.1:%d" % self.port
        self.proc = subprocess.Popen([sys.executable, LAB, "--port", str(self.port), "--progress-file", progress_file],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                     encoding="utf-8", errors="replace")
        t0 = time.time()
        while time.time() - t0 < 15:
            try:
                with urllib.request.urlopen(self.base + "/api/progress", timeout=1) as r:
                    r.read()
                return
            except Exception:
                time.sleep(0.2)
        self.stop()
        raise RuntimeError("vuln_lab 启动超时")

    def stop(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass

    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")

    def post(self, path, obj):
        req = urllib.request.Request(self.base + path, data=json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                                     headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))


def test_progress_persists_across_restart_and_submit():
    pf = os.path.join(TMP, "persist1.json")
    lab = Lab(pf)
    try:
        st, j = lab.post("/api/submit", {"flag": "flag{robots_txt_is_easy}"})
        assert st == 200 and j["ok"] and j["challenge_id"] == "robots", j
        assert lab.get("/api/progress")[1].find('"count": 1') >= 0 or json.loads(lab.get("/api/progress")[1])["count"] == 1
        assert os.path.isfile(pf), "提交后应写入进度文件"
        saved = json.load(open(pf, encoding="utf-8"))
        assert saved["done"] == ["robots"] and "updated_at" in saved, saved
        assert not os.path.exists(pf + ".tmp"), "原子写不应残留 .tmp"
        page = lab.get("/progress")[1]
        assert "已完成 <b>1</b> / 54 关（1.9%）" in page and "flag{" not in page
    finally:
        lab.stop()
    # 重启（新进程新端口）后仍在，再提交一个 flag 再重启
    lab2 = Lab(pf)
    try:
        p = json.loads(lab2.get("/api/progress")[1])
        assert p["count"] == 1 and p["done"] == ["robots"], p
        st, j = lab2.post("/api/submit", {"flag": "flag{look_at_headers}"})
        assert j["ok"] and j["challenge_id"] == "headers"
        p2 = json.loads(lab2.get("/api/progress")[1])
        assert p2["count"] == 2 and p2["done"] == ["headers", "robots"], p2
    finally:
        lab2.stop()
    lab3 = Lab(pf)
    try:
        p3 = json.loads(lab3.get("/api/progress")[1])
        assert p3["count"] == 2 and p3["done"] == ["headers", "robots"], p3
        page = lab3.get("/progress")[1]
        assert "已完成 <b>2</b> / 54 关（3.7%）" in page
    finally:
        lab3.stop()


def test_clear_persists_across_restart():
    pf = os.path.join(TMP, "persist2.json")
    lab = Lab(pf)
    try:
        st, j = lab.post("/api/progress", {"done": ["robots", "headers", "sqli_union"]})
        assert j["count"] == 3 and json.load(open(pf, encoding="utf-8"))["done"] == ["headers", "robots", "sqli_union"]
        st, j0 = lab.post("/api/progress", {"done": []})
        assert j0["count"] == 0 and json.load(open(pf, encoding="utf-8"))["done"] == []
    finally:
        lab.stop()
    lab2 = Lab(pf)
    try:
        p = json.loads(lab2.get("/api/progress")[1])
        assert p["count"] == 0 and p["done"] == [] and p["percent"] == 0.0, p
        assert "已完成 <b>0</b> / 54 关（0.0%）" in lab2.get("/progress")[1]
    finally:
        lab2.stop()


def test_corrupt_and_unknown_progress_tolerant():
    pf = os.path.join(TMP, "corrupt.json")
    open(pf, "w", encoding="utf-8").write("{not-json")
    lab = Lab(pf)
    try:
        p = json.loads(lab.get("/api/progress")[1])
        assert p["ok"] and p["count"] == 0, p
        # 覆盖成带未知 id / 非字符串条目的文件后再重启
        lab.post("/api/progress", {"done": ["robots"]})
        json.dump({"done": ["robots", "not_a_level", 123, None, "headers"]}, open(pf, "w", encoding="utf-8"))
    finally:
        lab.stop()
    lab2 = Lab(pf)
    try:
        p = json.loads(lab2.get("/api/progress")[1])
        assert p["count"] == 2 and p["done"] == ["headers", "robots"], p
    finally:
        lab2.stop()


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
    sys.exit(main())