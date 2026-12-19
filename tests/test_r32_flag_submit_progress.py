#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r32_flag_submit_progress.py — 第 32 轮（v1.3.0）：Flag 提交校验 + 进度同步到靶场 测试。

覆盖（真起 vuln_lab 子进程随机端口）：
  * POST /api/submit：33 颗合法 flag 全部 accepted 且各自归属明确；错误/空/坏 JSON 返回错误且不污染进度；
    提交成功自动计入 /api/progress（含 stage2 Boss flag）；
  * POST/GET /api/progress：全量覆盖同步、未知 id 报 unknown、坏载荷 400、清零；
  * GET /progress 学习进度板：显示已完成数量/百分比/勾选列表，且不泄露任何 flag；
  * study_progress.py --sync：把本地完成清单同步到靶场（done → 2/34，reset --sync → 0/34，坏 URL 友好退出 2）；
  * 不变量：33 个 flag 归属 33 个不同关卡 id，且都在 34 关里；首页/关卡表/进度板/进度 API 不泄露 flag。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "scripts", "web", "lab", "vuln_lab.py")
GUIDES = os.path.join(ROOT, "scripts", "web", "lab", "_lab_guides.py")
AUTO = os.path.join(ROOT, "scripts", "automation")
TMP = tempfile.mkdtemp(prefix="ctfkit-r32-")

ALL_FLAGS = [
    "flag{l4b_union_1s_e4sy}", "flag{l4b_bool_bl1nd_0k}", "flag{l4b_t1me_bl1nd_0k}", "flag{l4b_r3l1c_b0x_2077}",
    "flag{s2_sql_boss_box}", "flag{s2_nosql_regex_drawer}", "flag{s2_xss_cookie_heist}", "flag{s2_cmd_cat_flag}",
    "flag{s2_path_root_flag}", "flag{s2_ssrf_iam_creds}", "flag{s2_ssti_global_flag}", "flag{s2_crlf_boss_header}",
    "flag{s2_xxe_root_flag}",
    "flag{robots_txt_is_easy}", "flag{look_at_headers}", "flag{html_comment_hidden}", "flag{source_leak}",
    "flag{backup_file_leak}", "flag{js_file_leak}", "flag{api_json_debug}", "flag{cookie_admin_1}",
    "flag{idor_uid_0}", "flag{case_bypass_waf}", "flag{header_spoof_local}", "flag{user_agent_check}",
    "flag{try_post_method}", "flag{follow_redirect}", "flag{base64_is_easy}", "flag{rot13_is_easy}",
    "flag{url_encode_is_easy}", "flag{hex_encode_is_easy}", "flag{md5_is_password}", "flag{weak_password_admin}",
    "flag{x0r_g4t3_ok}",
    "flag{pyc_wh1sp3r_ok}",
    "flag{rc4_n0teb00k}",
    "flag{m4z3_p4th_0k}",
    "flag{l4y3r_by_l4y3r}",
    "flag{png_t4il_s3cr3t}",
    "flag{zero_w1dth_0k}",
    "flag{brainfuck_0k}",
    "flag{morse0k}",
    "flag{zip_c0mm3nt_0k}",
    "flag{c43s4r_t34_t1m3}",
    "flag{x0r_tw1n_k3y_0k}",
    "flag{rs4_sm4ll_e_0k}",
    "flag{iloveyou}",
    "flag{sh4r3d_pr1m3_gcd_0k}",
    "flag{r3t2w1n_0ffs3t_0k}",
    "flag{c4n4ry_byt3_by_byt3}",
    "flag{f0rm4t_str1ng_0ffs3t}",
    "flag{r0p_ch41n_plann3r}",
    "flag{r3t2l1bc_l34k_0k}",
]



def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


PORT = free_port()
BASE = "http://127.0.0.1:%d" % PORT
proc = subprocess.Popen([sys.executable, LAB, "--port", str(PORT), "--progress-file", os.path.join(TMP, "lab_progress.json")],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
_t0 = time.time()
while time.time() - _t0 < 15:
    try:
        with urllib.request.urlopen(BASE + "/", timeout=1) as r:
            r.read()
        break
    except Exception:
        time.sleep(0.2)
else:
    proc.kill()
    raise RuntimeError("vuln_lab 启动超时")


def http(path, data=None, method=None):
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Content-Type": "application/json; charset=utf-8"} if data is not None else {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read().decode("utf-8", "replace")
            return r.status, body
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def post_json(path, obj):
    return http(path, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "POST")


def run_script(script, args, timeout=60):
    p = subprocess.run([sys.executable, os.path.join(AUTO, script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def test_submit_all_33_flags_and_invalid_cases():
    # 先清零
    st, body = post_json("/api/progress", {"done": []})
    assert st == 200 and json.loads(body)["count"] == 0
    # 33 个 flag 全部 accepted，且映射到 33 个不同关卡
    owners = {}
    for f in ALL_FLAGS:
        st, body = post_json("/api/submit", {"flag": f})
        j = json.loads(body)
        assert st == 200 and j["ok"] is True and j["status"] == "accepted", (f, body)
        assert j["challenge_id"] and j["title"] and "完成" in j["message"], j
        assert j["progress"]["count"] >= 1
        owners.setdefault(j["challenge_id"], []).append(f)
    assert len(owners) == 53, "53 个 flag 应归属 53 个不同关卡: %d" % len(owners)
    meta_ids = {c["id"] for c in json.loads(http("/challenges")[1])["challenges"]}
    assert set(owners) <= meta_ids, set(owners) - meta_ids
    # 进度累计到 33/34
    prog = json.loads(http("/api/progress")[1])
    assert prog["ok"] and prog["count"] == 53 and prog["total"] == 54 and len(prog["done_titles"]) == 53, prog["count"]
    assert abs(prog["percent"] - 98.1) < 0.05, prog["percent"]
    # 错误 / 空 / 空白 / 大小写错 / 带空格：错误的不污染进度，带空格 trim 后可接受
    before = prog["count"]
    bad = json.loads(post_json("/api/submit", {"flag": "flag{wrong_one}"})[1])
    assert bad["ok"] is False and bad["status"] == "wrong" and "❌" in bad["message"], bad
    empty = json.loads(post_json("/api/submit", {"flag": "   "})[1])
    assert empty["ok"] is False and empty["status"] == "empty", empty
    st, raw = http("/api/submit", b"{bad json", "POST")
    assert st == 400 and json.loads(raw)["status"] == "bad_json", (st, raw)
    upper = json.loads(post_json("/api/submit", {"flag": "FLAG{ROBOTS_TXT_IS_EASY}"})[1])
    assert upper["ok"] is False and upper["status"] == "wrong", upper
    assert json.loads(http("/api/progress")[1])["count"] == before, "错误提交不应改变进度"
    trimmed = json.loads(post_json("/api/submit", {"flag": "  flag{robots_txt_is_easy}  "})[1])
    assert trimmed["ok"] is True and trimmed["challenge_id"] == "robots", trimmed


def test_progress_api_sync_page_and_no_flag_leak():
    # 重置为 2 关 + 1 个未知 id
    st, body = post_json("/api/progress", {"done": ["robots", "headers", "not_a_level"]})
    j = json.loads(body)
    assert st == 200 and j["ok"] and j["count"] == 2 and j["total"] == 54 and j["unknown"] == ["not_a_level"], j
    assert j["done"] == ["headers", "robots"], j["done"]
    assert len(j["done_titles"]) == 2 and abs(j["percent"] - 3.7) < 0.05, j
    g = json.loads(http("/api/progress")[1])
    assert g["count"] == 2 and g["done"] == ["headers", "robots"], g
    # 进度板 HTML
    st, page = http("/progress")
    assert st == 200 and "学习进度板" in page and "已完成 <b>2</b> / 54 关（3.7%）" in page, page[:300]
    assert page.count("✅") == 2 and "flag{" not in page, "进度板不应泄露 flag"
    assert "/guide/robots" in page and "/api/progress" in page
    # 坏载荷 400
    st, raw = post_json("/api/progress", {"done": "robots"})
    assert st == 400 and json.loads(raw)["ok"] is False, (st, raw)
    st, raw = http("/api/progress", b"[1,2,3]", "POST")
    assert st == 400 and json.loads(raw)["ok"] is False
    # 清零
    j0 = json.loads(post_json("/api/progress", {"done": []})[1])
    assert j0["count"] == 0 and j0["percent"] == 0.0, j0
    page0 = http("/progress")[1]
    assert "已完成 <b>0</b> / 54 关（0.0%）" in page0 and "✅" not in page0


def test_study_progress_script_sync_and_clear():
    f = os.path.join(TMP, "progress.json")
    post_json("/api/progress", {"done": []})
    code, out, err = run_script("study_progress.py", ["--file", f, "--done", "robots,headers", "--total", "54",
                                                      "--url", BASE, "--sync", "--json"])
    assert code == 0, (code, out, err)
    j = json.loads(out)
    assert j["ok"] and j["synced"] is True and j["count"] == 2 and j["percent"] == 3.7, j
    assert j["server_progress"]["count"] == 2 and sorted(j["server_progress"]["done"]) == ["headers", "robots"], j
    srv = json.loads(http("/api/progress")[1])
    assert srv["count"] == 2 and srv["done"] == ["headers", "robots"]
    # reset + sync → 靶场进度也归零
    code, out, err = run_script("study_progress.py", ["--file", f, "--reset", "--url", BASE, "--sync", "--json"])
    assert code == 0, (code, out, err)
    j2 = json.loads(out)
    assert j2["synced"] is True and j2["count"] == 0 and j2["server_progress"]["count"] == 0, j2
    assert json.loads(http("/api/progress")[1])["count"] == 0
    # 普通模式下（不带 --sync）即使靶场不可达也不出错（不联网）
    code, out, err = run_script("study_progress.py", ["--file", f, "--json"])
    assert code == 0 and json.loads(out)["synced"] is False
    # --sync + 坏 URL → 友好 JSON 错误 rc2
    code, out, err = run_script("study_progress.py", ["--file", f, "--url", "http://127.0.0.1:1", "--sync", "--json"])
    assert code == 2 and json.loads(out)["ok"] is False and "同步进度到靶场失败" in json.loads(out)["error"], (code, out)


def test_flag_index_matches_guides_and_metadata_no_leak():
    # 源码里的全部答案 flag 与 ALL_FLAGS 一致（53 颗）
    src = open(GUIDES, encoding="utf-8").read()
    guide_flags = set(re.findall(r"flag\{[a-z0-9_]+\}", src))
    assert guide_flags == set(ALL_FLAGS), (sorted(set(ALL_FLAGS) - guide_flags), sorted(guide_flags - set(ALL_FLAGS)))
    # /、/challenges、/guide、/progress、/api/progress 都不泄露 flag
    for path in ("/", "/challenges", "/guide", "/progress", "/api/progress"):
        body = http(path)[1]
        assert "flag{" not in body, path
    # /api/submit 的大小写/空格行为（trim 后精确匹配）
    post_json("/api/progress", {"done": []})
    r = json.loads(post_json("/api/submit", {"flag": "flag{hex_encode_is_easy}"})[1])
    assert r["ok"] and r["challenge_id"] == "hex" and "hex" in r["title"].lower(), r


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
    try:
        code = main()
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
    sys.exit(code)