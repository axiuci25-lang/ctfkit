#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r34_lab_next.py — 第 34 轮（v1.5.0）：学习模式「下一关推荐」与 /guide 进度标记测试。

覆盖：
  * GET /api/next：空进度按难度 入门→简单→进阶 推荐、带 guide/path/difficulty；
  * 同步进度后跳过已完成、remaining 递减；提交 flag 自动更新推荐；
  * 全部 34 关完成后 all_done=true、next=null；
  * /guide 页面显示已完成 N/34、✅/⬜ 标记与下一关推荐链接；
  * CLI --next 读取 --progress-file 输出推荐、不泄露任何 flag 字面量。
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
TMP = tempfile.mkdtemp(prefix="ctfkit-r34-lab-")


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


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
                urllib.request.urlopen(self.base + "/api/next", timeout=1).read()
                return
            except Exception:
                time.sleep(0.2)
        self.stop(); raise RuntimeError("vuln_lab 启动超时")

    def stop(self):
        try:
            self.proc.terminate(); self.proc.wait(timeout=3)
        except Exception:
            try: self.proc.kill()
            except Exception: pass

    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=5) as r:
            return r.read().decode("utf-8", "replace")

    def getj(self, path):
        return json.loads(self.get(path))

    def post(self, path, obj):
        req = urllib.request.Request(self.base + path, data=json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                                     headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read().decode("utf-8", "replace"))


def test_api_next_fresh_and_progress():
    pf = os.path.join(TMP, "next1.json")
    lab = Lab(pf)
    try:
        ch = lab.getj("/challenges")["challenges"]
        fresh = lab.getj("/api/next")
        assert fresh["ok"] and fresh["remaining"] == 44 and fresh["all_done"] is False
        assert fresh["progress"]["count"] == 0 and fresh["progress"]["total"] == 44
        nxt = fresh["next"]
        assert nxt["difficulty"] == "入门" and nxt["guide"] == "/guide/%s" % nxt["id"] and nxt["path"]
        assert len(fresh["suggestions"]) == 3
        rank = {"入门": 0, "简单": 1, "进阶": 2}
        ranks = [rank[s["difficulty"]] for s in fresh["suggestions"]]
        assert ranks == sorted(ranks), ranks
        # 剩余建议都在 /challenges 中存在
        ids = {c["id"] for c in ch}
        assert all(s["id"] in ids for s in fresh["suggestions"])
        # 标记前两关完成
        done = fresh["suggestions"][0]["id"], fresh["suggestions"][1]["id"]
        lab.post("/api/progress", {"done": list(done)})
        after = lab.getj("/api/next")
        assert after["remaining"] == 42 and after["progress"]["count"] == 2 and after["progress"]["percent"] == 4.5
        assert after["next"]["id"] not in done
        assert all(s["id"] not in done for s in after["suggestions"])
        assert set(after["done"]) == set(done)
    finally:
        lab.stop()


def test_next_updates_on_flag_submit_and_all_done():
    pf = os.path.join(TMP, "next2.json")
    lab = Lab(pf)
    try:
        first = lab.getj("/api/next")["next"]["id"]
        ch = lab.getj("/challenges")["challenges"]
        flag_map = {"robots": "flag{robots_txt_is_easy}"}
        cid = "robots"
        st = lab.post("/api/submit", {"flag": flag_map[cid]})
        assert st["ok"] and st["challenge_id"] == cid
        after = lab.getj("/api/next")
        assert cid in after["done"] and after["next"]["id"] != cid and after["remaining"] == 43
        # 全部完成
        all_ids = [c["id"] for c in ch]
        lab.post("/api/progress", {"done": all_ids})
        full = lab.getj("/api/next")
        assert full["all_done"] is True and full["next"] is None and full["suggestions"] == [] and full["remaining"] == 0
        assert "全部" in full["message"] and "44" in full["message"]
        page = lab.get("/guide")
        assert "已完成 <b>44</b> / 44 关" in page and "全部完成" in page
        assert "✅" in page and "⬜" not in page
    finally:
        lab.stop()


def test_guide_page_progress_and_marks():
    pf = os.path.join(TMP, "next3.json")
    lab = Lab(pf)
    try:
        page0 = lab.get("/guide")
        assert "已完成 <b>0</b> / 44 关" in page0 and "⬜" in page0 and "✅" not in page0
        assert "下一关推荐" in page0 and "/progress" in page0 and "/api/next" in page0
        lab.post("/api/progress", {"done": ["robots"]})
        page1 = lab.get("/guide")
        assert "已完成 <b>1</b> / 44 关" in page1 and "✅" in page1 and "⬜" in page1
        nx = lab.getj("/api/next")
        assert ('/guide/%s' % nx["next"]["id"]) in page1
        # /progress 进度板同样一致
        assert "已完成 <b>1</b> / 44 关" in lab.get("/progress")
    finally:
        lab.stop()


def test_cli_next():
    pf = os.path.join(TMP, "cli_next.json")
    json.dump({"done": ["robots", "headers"]}, open(pf, "w", encoding="utf-8"))
    p = subprocess.run([sys.executable, LAB, "--next", "--progress-file", pf], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=20, cwd=ROOT)
    assert p.returncode == 0, p.stderr
    assert "下一关推荐" in p.stdout and "进度: 2/44" in p.stdout and "推荐1:" in p.stdout
    assert "robots" not in p.stdout.split("推荐1:")[1].split("推荐2:")[0], p.stdout
    assert "flag{" not in p.stdout, p.stdout
    # 空进度文件
    pf0 = os.path.join(TMP, "cli_next0.json")
    p0 = subprocess.run([sys.executable, LAB, "--next", "--progress-file", pf0], capture_output=True, text=True,
                        encoding="utf-8", errors="replace", timeout=20, cwd=ROOT)
    assert p0.returncode == 0 and "下一关推荐" in p0.stdout and "进度: 0/44" in p0.stdout
    # 损坏进度文件也不崩
    pfb = os.path.join(TMP, "cli_next_bad.json")
    open(pfb, "w", encoding="utf-8").write("{bad")
    pb = subprocess.run([sys.executable, LAB, "--next", "--progress-file", pfb], capture_output=True, text=True,
                        encoding="utf-8", errors="replace", timeout=20, cwd=ROOT)
    assert pb.returncode == 0 and "下一关推荐" in pb.stdout and "progress" not in pb.stderr.lower()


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