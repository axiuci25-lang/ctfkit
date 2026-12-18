#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r28_watch_props.py — 第 28 轮「继续加强测试」：watch 系列属性 / 模糊 / 矩阵测试（7 条）。

覆盖：
  watch_compare  恒等对比（delta=0/无退化改善增删）+ 交换对称（regressions/improvements、new/removed 互换、delta 取反）
  watch_trend    随机事件属性：0<=可用率<=100、ok+fail==total、trend 与 split_delta 符号一致、status_sequence 长度上限、与 watch_report 聚合口径一致
  watch_diff     随机文本 fuzz：相同→无变化；不同→changed 且 added/removed 与反向互换、total 一致、max_lines 截断长度精确
  watch_task     1..7 分钟 × notify 矩阵：推荐命令/--due-only/--run-notify/cron/schtasks 参数一致
  watch_snapshot prune 矩阵 (n,k)：保留最近 min(n,k) 条保序、removed 正确、二次裁剪幂等且文件字节不变
  _watch_common  分隔符 fuzz（split_terms 无空/无重复/保序）+ extract_title 任意 bytes 不抛且 <=120 + validate_http_url 任意串不抛
  watch_alert    evaluate 随机文本属性：关键词告警集合与出现次数精确匹配、status 不符恰多一条、status=0 仅 network
"""
import json
import math
import os
import random
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
AUTO = os.path.join(SCRIPTS, "automation")
TMP = tempfile.mkdtemp(prefix="ctfkit-r28-props-")
sys.path.insert(0, AUTO)

import _watch_common as C  # noqa: E402
import watch_alert as A  # noqa: E402
import watch_compare as CMP  # noqa: E402
import watch_diff as D  # noqa: E402
import watch_report as R  # noqa: E402
import watch_snapshot as S  # noqa: E402
import watch_task as K  # noqa: E402
import watch_trend as T  # noqa: E402


def test_watch_compare_identity_and_swap_properties():
    a = {"http://a/": {"name": "A", "availability_pct": 100.0, "total": 2, "ok_count": 2, "changed_count": 0, "latest_status": 200, "latest_ok": True},
         "http://b/": {"name": "", "availability_pct": 50.0, "total": 2, "ok_count": 1, "changed_count": 1, "latest_status": 200, "latest_ok": True}}
    b = {"http://a/": {"name": "A", "availability_pct": 50.0, "total": 2, "ok_count": 1, "changed_count": 2, "latest_status": 500, "latest_ok": False},
         "http://c/": {"name": "", "availability_pct": 100.0, "total": 1, "ok_count": 1, "changed_count": 0, "latest_status": 200, "latest_ok": True}}
    ident = CMP.compare(a, a)
    assert ident["ok"] is True and ident["regressions"] == [] and ident["improvements"] == [] and ident["new_targets"] == [] and ident["removed_targets"] == [], ident
    for row in ident["compared"]:
        assert row["status"] == "compared" and row["trend"] == "same" and row["availability_delta"] == 0.0 and row["total_delta"] == 0 and row["changed_delta"] == 0 and row["status_changed"] is False, row
    fwd, rev = CMP.compare(a, b), CMP.compare(b, a)
    assert fwd["new_targets"] == ["http://c/"] and fwd["removed_targets"] == ["http://b/"], fwd
    assert rev["new_targets"] == ["http://b/"] and rev["removed_targets"] == ["http://c/"], rev  # new/removed 互换
    assert fwd["regressions"] == ["http://a/"] and rev["improvements"] == ["http://a/"], (fwd, rev)  # 退化/改善互换
    fa = {r["url"]: r for r in fwd["compared"]}["http://a/"]
    ra = {r["url"]: r for r in rev["compared"]}["http://a/"]
    assert fa["availability_delta"] == -50.0 and ra["availability_delta"] == 50.0 and fa["availability_delta"] == -ra["availability_delta"], (fa, ra)
    assert fa["status_changed"] is True and ra["status_changed"] is True, (fa, ra)
    # normalize(report 形状) 与 normalize(history 事件) 对同一数据应一致
    rep = {"targets": [{"url": "http://x/", "name": "X", "availability_pct": 75.0, "total": 4, "ok_count": 3, "changed_count": 1, "latest": {"status": 200, "ok": True}}]}
    n = CMP.normalize(rep)["http://x/"]
    assert n["availability_pct"] == 75.0 and n["total"] == 4 and n["changed_count"] == 1 and n["latest_status"] == 200 and n["latest_ok"] is True, n


def test_watch_trend_random_bounds_and_report_consistency():
    rnd = random.Random(20261218)
    for _ in range(25):
        events = []
        for _i in range(rnd.randint(0, 14)):
            url = rnd.choice(["http://a/", "http://b/", "http://c/"])
            ok = rnd.random() < 0.65
            events.append({"ts": rnd.randint(1, 100), "url": url, "name": rnd.choice(["", "n"]), "ok": ok,
                           "status": 200 if ok else rnd.choice([0, 404, 500]), "ms": rnd.choice([0, 3, 17.5]),
                           "changed": ["sha256"] if rnd.random() < 0.3 else []})
        last = rnd.choice([1, 2, 5, 20])
        targets = T.aggregate_trend(events, last=last)
        rep = {t["url"]: t for t in R.aggregate(events)[0]}
        assert len(targets) == len(rep), (len(targets), len(rep))
        for t in targets:
            assert 0.0 <= t["availability_pct"] <= 100.0, t
            assert t["ok_count"] + t["fail_count"] == t["total"], t
            assert t["avg_ms"] >= 0.0, t
            assert 1 <= len(t["status_sequence"]) <= max(1, last) if t["total"] > 0 else True, t
            sign = 1 if t["split_delta"] > 0 else (-1 if t["split_delta"] < 0 else 0)
            want = {1: "improving", -1: "declining", 0: "stable"}[sign]
            assert t["trend"] == want, t
            assert math.isclose(t["availability_pct"], rep[t["url"]]["availability_pct"], abs_tol=0.11), (t, rep[t["url"]])
            assert t["total"] == rep[t["url"]]["total"] and t["change_count"] == rep[t["url"]]["changed_count"], (t, rep[t["url"]])


def test_watch_diff_fuzz_symmetry_and_truncation():
    rnd = random.Random(777)
    alphabet = ["a", "b", " ", "\n", "中文", "🙈"]
    for _ in range(40):
        a = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 30)))
        b = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 30)))
        assert D.diff_texts(a, a, 10) == (False, 0, [], 0, 0)
        ch, total, preview, added, removed = D.diff_texts(a, b, 1000)
        if a == b:
            continue
        assert ch is True and added + removed >= 1 and total >= added + removed >= 1, (a, b, ch, total, added, removed)
        assert len(preview) == total, (total, len(preview))
        # 反向互换：a→b 的 added 等于 b→a 的 removed
        ch2, total2, _p2, added2, removed2 = D.diff_texts(b, a, 1000)
        assert ch2 is True and total2 == total and added == removed2 and removed == added2, (added, removed, added2, removed2, total, total2)
        # max_lines 截断长度精确 = min(total, k)
        for k in (0, 1, 3):
            c3, t3, p3, _a3, _r3 = D.diff_texts(a, b, k)
            assert c3 is True and t3 == total and len(p3) == min(total, k), (k, total, len(p3))


def test_watch_task_plan_matrix():
    for n in range(1, 8):
        for notify in (False, True):
            p = K.build_plan("w.json", "s.json", "h.jsonl", n, notify=notify)
            assert p["tick_cmd"].count("watch_run.py") == 1 and "--due-only" in p["tick_cmd"] and "--json" in p["tick_cmd"], p
            for f in ("w.json", "s.json", "h.jsonl"):
                assert f in p["tick_cmd"], (f, p["tick_cmd"])
            assert p["tick_cmd_notify"].startswith(p["tick_cmd"]) and "--run-notify" in p["tick_cmd_notify"] and "--beep" in p["tick_cmd_notify"], p
            assert p["recommended_cmd"] == (p["tick_cmd_notify"] if notify else p["tick_cmd"]), (n, notify)
            assert p["linux_cron"].startswith("*/%d * * * * " % n) and "watch_run.py" in p["linux_cron"] and "watch_tick.log" in p["linux_cron"], p
            assert "/SC MINUTE /MO %d" % n in p["windows_schtasks"] and "/TN \"ctfkit-watch\"" in p["windows_schtasks"], p
            assert "/Delete /TN \"ctfkit-watch\" /F" in p["windows_delete"] and p["note"], p
    # 同一个 build_plan 纯函数：不修改入参、相同入参结果稳定
    p1 = K.build_plan("a", "b", "c", 3)
    p2 = K.build_plan("a", "b", "c", 3)
    assert p1 == p2, (p1, p2)


def test_watch_snapshot_prune_matrix_idempotent():
    for n, k in ((0, 1), (1, 1), (5, 2), (10, 4), (3, 5)):
        hp = os.path.join(TMP, "prune_%d_%d.jsonl" % (n, k))
        with open(hp, "w", encoding="utf-8") as f:
            for i in range(n):
                f.write(json.dumps({"ts": i, "url": "http://a/", "ok": True, "status": 200, "changed": []}) + "\n")
            f.write("bad line\n")
        res = S.prune_history(hp, k)
        kept = min(n, k)
        assert res["before"] == n and res["kept"] == kept and res["removed"] == max(0, n - kept) and res["skipped_lines"] == 1, (n, k, res)
        if res["removed"] > 0:
            evs = [json.loads(x) for x in open(hp, encoding="utf-8").read().strip().splitlines()]
            assert [e["ts"] for e in evs] == list(range(n))[-k:], (n, k, [e["ts"] for e in evs])
        before_bytes = open(hp, "rb").read()
        res2 = S.prune_history(hp, k)
        assert res2["removed"] == 0 and res2["kept"] == res["kept"], res2
        assert open(hp, "rb").read() == before_bytes, "二次裁剪不应改变文件字节"


def test_watch_common_fuzz_split_title_validate():
    rnd = random.Random(424242)
    seps = [",", "，", ";", "；", " ", "\n", "\t"]
    for _ in range(50):
        parts = ["".join(rnd.choice("abcXYZ09-_") for _ in range(rnd.randint(0, 4))) for _ in range(rnd.randint(0, 8))]
        text = "".join(p + rnd.choice(seps) for p in parts)
        toks = C.split_terms(text)
        assert all(toks), toks
        assert len(toks) == len(set(toks)), toks
        for tok in toks:
            assert not any(s in tok for s in seps), tok
        # 保序去重：按分隔符手工切出的序列去重后应与 split_terms 一致
        manual = []
        for seg in __import__('re').split(r'[\s,，;；]+', text):
            if seg and seg not in manual:
                manual.append(seg)
        assert toks == manual, (toks, manual)
    for _ in range(30):
        raw = bytes(rnd.randint(0, 255) for _ in range(rnd.randint(0, 300)))
        title = C.extract_title(raw)
        assert isinstance(title, str) and len(title) <= 120, title
        s = rnd.choice(["x", "http://", "ftp://h:1", "http://h:8899/a?b=1", "::", "   ", "<title>a</title>"])
        ok, reason = C.validate_http_url(s)
        assert isinstance(ok, bool) and isinstance(reason, str), (s, ok, reason)
    many = ("<title>" + " ".join(["word"] * 200) + "</title>").encode("utf-8")
    assert len(C.extract_title(many)) == 120, len(C.extract_title(many))
    assert C.extract_title(b"<TITLE>x</TITLE>") == "x"


def test_watch_alert_evaluate_random_property():
    import re
    rnd = random.Random(31415)
    vocab = ["flag", "admin", "FLAG{", "token", "zzz", "中文"]
    for _ in range(30):
        words = [rnd.choice(vocab) for _ in range(rnd.randint(0, 12))]
        text = " ".join(words)
        kws = rnd.sample(vocab, rnd.randint(0, 4))
        alerts = A.evaluate("http://x/", 200, text, "", 200, kws, [])
        kw_alerts = {a["pattern"]: a for a in alerts if a["kind"] == "keyword"}
        expect = {kw for kw in kws if kw.lower() in text.lower()}
        assert set(kw_alerts) == expect, (text, kws, kw_alerts, expect)
        assert all(a["kind"] == "keyword" for a in alerts), alerts  # 状态 200 且无正则时不应有其他告警
        for kw in expect:
            assert kw_alerts[kw]["count"] == text.lower().count(kw.lower()), kw_alerts[kw]
            assert kw_alerts[kw]["contexts"] and kw.lower() in kw_alerts[kw]["contexts"][0].lower(), kw_alerts[kw]
        # 状态码不符：恰好多一条 status
        bad = A.evaluate("http://x/", 500, text, "", 200, kws, [])
        st = [a for a in bad if a["kind"] == "status"]
        assert len(st) == 1 and st[0]["actual"] == 500 and st[0]["expected"] == 200, bad
        # 无响应：只有一条 network，与关键词无关
        net = A.evaluate("http://x/", 0, text, "Timeout", 200, kws, [re.compile("flag", re.I)])
        assert len(net) == 1 and net[0]["kind"] == "network" and net[0]["detail"] == "Timeout", net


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