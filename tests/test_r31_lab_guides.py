#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r31_lab_guides.py — 第 31 轮（v1.2.0）：VulnLab 学习模式（/guide 题解 / 学校模式）测试。

覆盖：
  * 44 关每关都有题解（knowledge / steps / commands / answers / pitfalls），与 /challenges 元数据一致；
  * /guide 目录 44 个链接、不泄露任何 flag；/guide/<id> 页面完整且答案正确（含 14 关两阶段 Boss 提示）；
  * 所有 53 颗唯一 flag（原 33 + 新篇 20）都出现在题解答案里，没有遗漏；
  * xss 题解页的剧情 `<script>` 被 HTML 转义（不破坏页面）；未知 id 返回 404 友好页；
  * ?format=json 机读结构正确；首页含 /guide 入口且仍不泄露 flag；
  * CLI `--guide`（全部 44 份 / 单关 / 不存在 id 退出 2）。
"""
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "scripts", "web", "lab", "vuln_lab.py")

EXPECTED_FLAGS = {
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
}


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


PORT = free_port()
BASE = "http://127.0.0.1:%d" % PORT
proc = subprocess.Popen([sys.executable, LAB, "--port", str(PORT)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                        text=True, encoding="utf-8", errors="replace")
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


def fetch(path):
    try:
        with urllib.request.urlopen(BASE + path, timeout=5) as r:
            return r.status, dict(r.headers.items()), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read().decode("utf-8", "replace")


def test_guide_index_and_metadata_links():
    st, _, body = fetch("/guide")
    assert st == 200 and "学习模式" in body and "剧透警告" in body, body[:200]
    assert "flag{" not in body, "学习模式目录不应直接泄露答案"
    st2, _, cbody = fetch("/challenges")
    meta = json.loads(cbody)
    assert meta["count"] == 54 and "flag{" not in cbody
    for c in meta["challenges"]:
        assert c.get("guide") == "/guide/%s" % c["id"], c
        assert ('href="/guide/%s"' % c["id"]) in body, c["id"]
    # 首页有学习模式入口且仍不泄露答案
    home = fetch("/")[2]
    assert 'href="/guide"' in home and "学习模式" in home and "flag{" not in home


def test_every_guide_json_and_html_complete():
    meta = json.loads(fetch("/challenges")[2])
    ids = [c["id"] for c in meta["challenges"]]
    all_flags = set()
    staged = 0
    for cid in ids:
        st, hd, raw = fetch("/guide/%s?format=json" % cid)
        assert st == 200 and "application/json" in hd.get("Content-Type", ""), (cid, st, hd)
        g = json.loads(raw)
        assert g["id"] == cid and g["title"] and g["category"] and g["difficulty"] and g["path"], cid
        assert g["story"] and g["hint"], cid
        assert isinstance(g["knowledge"], str) and len(g["knowledge"]) >= 6, cid
        assert isinstance(g["steps"], list) and len(g["steps"]) >= 1 and all(isinstance(s, str) and s for s in g["steps"]), cid
        assert isinstance(g["commands"], list) and len(g["commands"]) >= 1 and all(x.startswith("http") or x.startswith("curl") or x.startswith("python") for x in g["commands"]), cid
        assert isinstance(g["answers"], list) and len(g["answers"]) >= 1, cid
        assert isinstance(g["pitfalls"], str) and len(g["pitfalls"]) >= 4, cid
        if g["stages"] == 2:
            staged += 1
            assert g.get("stage2_hint"), cid
        else:
            assert not g.get("stage2_hint"), cid
        flags_here = set(re.findall(r"flag\{[a-z0-9_]+\}", " ".join(g["answers"])))
        assert flags_here, (cid, g["answers"])
        all_flags |= flags_here
        # HTML 版本完整
        st2, _, html_body = fetch("/guide/%s" % cid)
        assert st2 == 200, cid
        for kw in ("知识点", "分步思路", "验证命令", "答案", "常见坑"):
            assert kw in html_body, (cid, kw)
        for f in flags_here:
            assert f in html_body, (cid, f)
        # 题解 HTML 中剧情正确转义（xss 的 <script> 不能变裸标签）
        if cid == "xss":
            assert "<script>" not in html_body and "&lt;script&gt;" in html_body
    assert staged == 14, staged
    # 不变量：33 颗唯一 flag 全部覆盖，且题解里没有不认识的 flag
    assert all_flags == EXPECTED_FLAGS, (sorted(EXPECTED_FLAGS - all_flags), sorted(all_flags - EXPECTED_FLAGS))


def test_guide_detail_content_quality():
    # 抽查：SQL 家族题解提到 stage2；hex 题解给解码命令与答案；robots 给路径；nosql 给 $regex
    for cid, must in [
        ("sqli_union", ["UNION", "stage2", "flag{s2_sql_boss_box}", "ORDER BY"]),
        ("sqli_err", ["extractvalue", "stage2"]),
        ("sqli_time", ["sleep(2)", "stage2"]),
        ("sqli_post", ["curl", "POST", "stage2"]),
        ("xxe", ["file:///flag", "flag{s2_xxe_root_flag}"]),
        ("hex", ["bytes.fromhex", "flag{hex_encode_is_easy}"]),
        ("robots", ["/robots.txt", "/easy/hidden-admin", "flag{robots_txt_is_easy}"]),
        ("nosql", ["$regex", "flag{s2_nosql_regex_drawer}"]),
    ]:
        raw = fetch("/guide/%s?format=json" % cid)[2]
        blob = json.dumps(json.loads(raw), ensure_ascii=False)
        for kw in must:
            assert kw in blob, (cid, kw)


def test_unknown_guide_and_friendly_404():
    st, _, body = fetch("/guide/not_a_real_level")
    assert st == 404 and "题解不存在" in body and "/guide" in body, (st, body[:200])
    st2, _, body2 = fetch("/guide/sqli_union/extra")
    assert st2 == 404 and "题解不存在" in body2


def test_cli_guide_all_single_and_unknown():
    p = subprocess.run([sys.executable, LAB, "--guide"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    assert p.returncode == 0 and "共 54 份题解" in p.stdout and p.stdout.count("知识点：") == 54, p.stdout[-300:]
    for kw in ("## ", "分步思路", "命令/载荷", "答案：", "常见坑："):
        assert kw in p.stdout, kw
    p2 = subprocess.run([sys.executable, LAB, "--guide", "sqli_union"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    assert p2.returncode == 0 and "共 1 份题解" in p2.stdout and "flag{s2_sql_boss_box}" in p2.stdout, p2.stdout
    p3 = subprocess.run([sys.executable, LAB, "--guide", "no_such_id"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    assert p3.returncode == 2 and "没有这个关卡 id" in p3.stderr, (p3.returncode, p3.stderr)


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