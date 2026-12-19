#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_r42_automation_ops.py — 第 42 轮（v1.10.0）：automation 脚本库 +10（运维/自愈 7 + 文件批处理 2 + 报告 1）。

覆盖：manifest 登记（331 工具 / automation 50 / 新子类 14_automation_ops）、env_audit、disk_scan、dup_files、
backup_verify、safe_unzip（含路径穿越/超限/覆盖保护）、dir_snapshot、log_rotate、text_replace、jsonl_report、port_probe。
"""
import hashlib
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
MAN = os.path.join(SCRIPTS, "manifest.json")
TMP = tempfile.mkdtemp(prefix="ctfkit-r42-")


def tmp(name):
    p = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def run(script, *args, timeout=120):
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "automation", script)] + list(args),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
    return p.returncode, p.stdout, p.stderr


def run_json(script, *args, expect=0, timeout=120):
    code, out, err = run(script, *(list(args) + ["--json"]), timeout=timeout)
    assert code == expect, (script, args, code, out[-400:], err[-300:])
    return json.loads(out)


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    kw = {} if isinstance(data, bytes) else {"encoding": "utf-8", "newline": ""}
    with open(path, mode, **kw) as f:
        f.write(data)
    return path


def test_manifest_r42_registration():
    m = json.load(open(MAN, encoding="utf-8"))
    assert m["app"]["version"] == "1.10.2", m["app"]["version"]
    assert len(m["tools"]) == 331 and len({t["id"] for t in m["tools"]}) == 331
    auto = [t for t in m["tools"] if t["category"] == "automation"]
    assert len(auto) == 50, len(auto)
    ops = [t for t in auto if t["group"] == "14_automation_ops"]
    assert [t["id"] for t in ops] == ["auto_env_audit", "auto_disk_scan", "auto_dup_files", "auto_backup_verify",
                                      "auto_safe_unzip", "auto_dir_snapshot", "auto_port_probe"], [t["id"] for t in ops]
    files = [t["id"] for t in auto if t["group"] == "14_automation_files"]
    assert files[-2:] == ["auto_log_rotate", "auto_text_replace"], files
    report = [t["id"] for t in auto if t["group"] == "14_automation_report"]
    assert report[-1] == "auto_jsonl_report", report
    by = {t["id"]: t for t in auto}
    assert by["auto_port_probe"]["network"] is True
    for tid in ("auto_env_audit", "auto_disk_scan", "auto_dup_files", "auto_backup_verify", "auto_safe_unzip",
                "auto_dir_snapshot", "auto_log_rotate", "auto_text_replace", "auto_jsonl_report"):
        assert by[tid]["network"] is False, tid
    for tid in ("auto_env_audit", "auto_disk_scan", "auto_dup_files", "auto_backup_verify", "auto_safe_unzip",
                "auto_dir_snapshot", "auto_port_probe", "auto_log_rotate", "auto_text_replace", "auto_jsonl_report"):
        t = by[tid]
        assert t["status"] == "ready" and t["checksum"], tid
        assert os.path.isfile(os.path.join(SCRIPTS, t["entry"])), tid
        assert "第 42 轮" in t["changes"], t["changes"]
    pages = open(os.path.join(ROOT, "src", "main", "kotlin", "ctfkit", "Pages.kt"), encoding="utf-8").read()
    assert '"14_automation_ops" -> "运维 · 自愈"' in pages


def test_env_audit():
    j = run_json("env_audit.py")
    assert j["ok"] is True
    for k in ("os", "release", "machine", "python", "executable", "cwd", "commands", "proxies_present", "disk", "checks", "warnings"):
        assert k in j, k
    assert isinstance(j["commands"], dict) and "python" in j["commands"] and "git" in j["commands"]
    assert j["disk"] and j["disk"]["total"] >= j["disk"]["free"] >= 0 and 0 <= j["disk"]["free_pct"] <= 100
    assert any(c["name"] == "python" and c["ok"] for c in j["checks"])
    assert isinstance(j["warnings"], list)
    code, out, err = run("env_audit.py")
    assert code == 0 and "环境体检" in out and "Python" in out, (code, out[-200:], err[-200:])


def test_disk_scan():
    d = tmp("disk")
    write(os.path.join(d, "a.txt"), b"x" * 100)
    write(os.path.join(d, "b.py"), b"y" * 300)
    write(os.path.join(d, "sub", "c.txt"), b"z" * 100)
    write(os.path.join(d, "sub", "noext"), b"q" * 50)
    j = run_json("disk_scan.py", "--dir", d, "--top", "2")
    assert j["ok"] and j["file_count"] == 4 and j["total_bytes"] == 550, j
    assert [f["path"] for f in j["top_files"]] == ["b.py", "a.txt"], j["top_files"]
    ex = {e["ext"]: e for e in j["by_ext"]}
    assert ex[".txt"]["count"] == 2 and ex[".txt"]["bytes"] == 200 and ex[".py"]["bytes"] == 300
    assert ex["(无扩展名)"]["count"] == 1
    j2 = run_json("disk_scan.py", "--dir", d, "--min-mb", "0.0002")
    assert j2["over_min_count"] == 1 and j2["top_files"][0]["path"] == "b.py", j2
    bad = run_json("disk_scan.py", "--dir", os.path.join(d, "nope"), expect=2)
    assert bad["ok"] is False and "不存在" in bad["error"]


def test_dup_files():
    d = tmp("dups")
    write(os.path.join(d, "x", "one.txt"), b"hello")
    write(os.path.join(d, "y", "two.txt"), b"hello")
    write(os.path.join(d, "three.txt"), b"world")
    write(os.path.join(d, "four.txt"), b"worle")  # 同大小但内容不同 → 不应成组
    write(os.path.join(d, "small.bin"), b"a")
    j = run_json("dup_files.py", "--dir", d)
    assert j["ok"] and j["scanned"] == 5 and j["duplicate_groups"] == 1, j
    g = j["groups"][0]
    assert g["size"] == 5 and g["count"] == 2 and g["wasted_bytes"] == 5, g
    assert g["paths"] == ["x/one.txt", "y/two.txt"], g["paths"]
    assert g["sha256"] == hashlib.sha256(b"hello").hexdigest()
    j2 = run_json("dup_files.py", "--dir", d, "--min-size", "2")
    assert j2["scanned"] == 4 and j2["duplicate_groups"] == 1, j2
    j3 = run_json("dup_files.py", "--dir", d, "--max-size", "1")
    assert j3["scanned"] == 1 and j3["duplicate_groups"] == 0, j3
    bad = run_json("dup_files.py", "--dir", os.path.join(d, "nope"), expect=2)
    assert bad["ok"] is False
    assert run_json("dup_files.py", "--dir", d, "--min-size", "-1", expect=2)["ok"] is False


def test_backup_verify():
    src = tmp("bk_src")
    bk = tmp("bk_dst")
    write(os.path.join(src, "a.txt"), b"aaa")
    write(os.path.join(src, "sub", "b.txt"), b"bbb")
    write(os.path.join(bk, "a.txt"), b"aaa")
    write(os.path.join(bk, "sub", "b.txt"), b"bbb")
    j0 = run_json("backup_verify.py", "--src", src, "--backup", bk)
    assert j0["ok"] is True and j0["same"] == 2 and not j0["missing"] and not j0["extra"] and not j0["changed"], j0
    # 制造缺失 / 多出 / 变更
    os.remove(os.path.join(bk, "a.txt"))
    write(os.path.join(bk, "sub", "b.txt"), b"BBB!")
    write(os.path.join(bk, "extra.bin"), b"zz")
    j1 = run_json("backup_verify.py", "--src", src, "--backup", bk, expect=1)
    assert j1["ok"] is False, j1
    assert j1["missing"] == ["a.txt"] and j1["extra"] == ["extra.bin"], j1
    assert [c["path"] for c in j1["changed"]] == ["sub/b.txt"], j1
    bad = run_json("backup_verify.py", "--src", src, "--backup", os.path.join(bk, "nope"), expect=2)
    assert bad["ok"] is False


def test_safe_unzip():
    good = tmp("zip/good.zip")
    with zipfile.ZipFile(good, "w") as z:
        z.writestr("a.txt", "hello")
        z.writestr("sub/b.txt", "world!")
    out = tmp("zip/out")
    j = run_json("safe_unzip.py", "--zip", good, "--out", out)
    assert j["ok"] and j["extracted"] is False and j["files"] == 2 and j["total_bytes"] == 11, j
    assert j["plan"] == ["a.txt", "sub/b.txt"] and not os.path.exists(out), "干跑不应创建目录"
    j2 = run_json("safe_unzip.py", "--zip", good, "--out", out, "--apply")
    assert j2["ok"] and j2["extracted"] and j2["files_written"] == 2, j2
    assert open(os.path.join(out, "a.txt"), encoding="utf-8").read() == "hello"
    assert open(os.path.join(out, "sub", "b.txt"), encoding="utf-8").read() == "world!"
    j3 = run_json("safe_unzip.py", "--zip", good, "--out", out, "--apply", expect=1)
    assert j3["ok"] is False and j3["existing"] == ["a.txt", "sub/b.txt"], j3
    j4 = run_json("safe_unzip.py", "--zip", good, "--out", out, "--apply", "--overwrite")
    assert j4["ok"] and j4["files_written"] == 2, j4
    # 路径穿越恶意 zip
    evil = tmp("zip/evil.zip")
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("../evil.txt", "bad")
        z.writestr("/abs.txt", "bad2")
    j5 = run_json("safe_unzip.py", "--zip", evil, "--out", tmp("zip/evil_out"), "--apply", expect=1)
    assert j5["ok"] is False and j5["extracted"] is False and len(j5["suspicious"]) == 2, j5
    reasons = {r for s in j5["suspicious"] for r in s["reasons"]}
    assert "path_traversal" in reasons and "absolute_path" in reasons, reasons
    assert not os.path.exists(os.path.join(TMP, "zip", "evil.txt")), "绝不能写出目标目录"
    # 超过解压大小上限
    j6 = run_json("safe_unzip.py", "--zip", good, "--out", tmp("zip/too_big"), "--max-mb", "0.00001", expect=1)
    assert j6["ok"] is False and "上限" in j6["error"], j6
    # 不存在 / 非 zip
    assert run_json("safe_unzip.py", "--zip", os.path.join(TMP, "no.zip"), "--out", out, expect=2)["ok"] is False
    notzip = write(tmp("zip/notzip.zip"), b"not a zip")
    assert run_json("safe_unzip.py", "--zip", notzip, "--out", out, expect=2)["ok"] is False


def test_dir_snapshot():
    d = tmp("snapdir")
    write(os.path.join(d, "a.txt"), b"aaa")
    write(os.path.join(d, "sub", "b.txt"), b"bbb")
    snap = tmp("snap.json")
    j = run_json("dir_snapshot.py", "--dir", d, "--save", snap)
    assert j["ok"] and j["files"] == 2 and j["total_bytes"] == 6 and j["saved"] == os.path.abspath(snap), j
    assert os.path.isfile(snap)
    raw = json.load(open(snap, encoding="utf-8"))
    assert raw["files"]["a.txt"]["sha256"] == hashlib.sha256(b"aaa").hexdigest()
    j2 = run_json("dir_snapshot.py", "--dir", d, "--compare", snap)
    assert j2["ok"] and j2["compare"]["same"] is True and j2["compare"]["same_count"] == 2, j2
    write(os.path.join(d, "a.txt"), b"aaaa")
    write(os.path.join(d, "new.txt"), b"new")
    os.remove(os.path.join(d, "sub", "b.txt"))
    j3 = run_json("dir_snapshot.py", "--dir", d, "--compare", snap, expect=1)
    c = j3["compare"]
    assert j3["ok"] is False and c["added"] == ["new.txt"] and c["removed"] == ["sub/b.txt"] and c["changed"] == ["a.txt"], j3
    bad = write(tmp("snap_bad.json"), b"{not json")
    assert run_json("dir_snapshot.py", "--dir", d, "--compare", bad, expect=2)["ok"] is False
    assert run_json("dir_snapshot.py", "--dir", d, expect=2)["ok"] is False
    assert run_json("dir_snapshot.py", "--dir", os.path.join(d, "nope"), "--save", snap, expect=2)["ok"] is False


def test_log_rotate():
    p = tmp("rotate/app.log")
    write(p, b"x" * 100)
    j = run_json("log_rotate.py", "--file", p, "--max-kb", "1", "--keep", "2")
    assert j["ok"] and j["needed"] is False and j["reason"] == "below_threshold" and j["plan"] == [], j
    assert os.path.getsize(p) == 100
    write(p, b"a" * 2048)
    j2 = run_json("log_rotate.py", "--file", p, "--max-kb", "1", "--keep", "2")
    assert j2["needed"] is True and j2["applied"] is False and os.path.getsize(p) == 2048, j2
    j3 = run_json("log_rotate.py", "--file", p, "--max-kb", "1", "--keep", "2", "--apply")
    assert j3["ok"] and j3["applied"] is True and not os.path.exists(p) and os.path.isfile(p + ".1"), j3
    assert os.path.getsize(p + ".1") == 2048
    # 再轮转两次，验证 keep=2 只留 .1/.2，不出现 .3
    for tag in (b"b" * 2048, b"c" * 2048):
        write(p, tag)
        run_json("log_rotate.py", "--file", p, "--max-kb", "1", "--keep", "2", "--apply")
    assert os.path.isfile(p + ".1") and os.path.isfile(p + ".2") and not os.path.exists(p + ".3"), os.listdir(os.path.dirname(p))
    assert open(p + ".1", "rb").read() == b"c" * 2048
    assert open(p + ".2", "rb").read() == b"b" * 2048
    jmiss = run_json("log_rotate.py", "--file", os.path.join(TMP, "rotate", "no.log"))
    assert jmiss["ok"] and jmiss["needed"] is False and jmiss["reason"] == "file_missing", jmiss
    assert run_json("log_rotate.py", "--file", p, "--keep", "0", expect=2)["ok"] is False
    assert run_json("log_rotate.py", "--file", p, "--max-kb", "0", expect=2)["ok"] is False


def test_text_replace():
    d = tmp("txtdir")
    a = write(os.path.join(d, "a.md"), "foo foo\n")
    b = write(os.path.join(d, "sub", "b.py"), "foo TODO\n")
    bind = write(os.path.join(d, "bin.dat"), b"foo\x00\x01foo")
    lat = write(os.path.join(d, "latin.txt"), b"foo \xe9")
    j = run_json("text_replace.py", "--dir", d, "--find", "foo", "--replace", "bar", "--include", "*.md")
    assert j["ok"] and j["replacements"] == 2 and j["files_matched"] == 1, j
    assert [f["path"] for f in j["files"]] == ["a.md"], j["files"]
    assert open(a, encoding="utf-8").read() == "foo foo\n", "干跑不能改文件"
    j2 = run_json("text_replace.py", "--dir", d, "--find", "foo", "--replace", "bar", "--include", "*.md", "--apply", "--backup")
    assert j2["ok"] and j2["replacements"] == 2 and j2["files"][0]["applied"] is True, j2
    assert open(a, encoding="utf-8").read() == "bar bar\n"
    assert open(a + ".bak", encoding="utf-8").read() == "foo foo\n"
    # 不带 include：全扫，但应跳过二进制与非 UTF-8
    j3 = run_json("text_replace.py", "--dir", d, "--find", "TODO", "--replace", "DONE", "--apply")
    assert j3["ok"] and j3["files_matched"] == 1 and j3["files"][0]["path"] == "sub/b.py", j3
    assert open(b, encoding="utf-8").read() == "foo DONE\n"
    assert j3["skipped_binary"] >= 1 and j3["skipped_encoding"] >= 1, j3
    assert open(bind, "rb").read() == b"foo\x00\x01foo" and open(lat, "rb").read() == b"foo \xe9"
    # 正则 + 忽略大小写
    c = write(os.path.join(d, "c.txt"), "abc123 ABC456\n")
    j4 = run_json("text_replace.py", "--dir", d, "--find", r"[abc]+\d+", "--replace", "X", "--regex", "--ignore-case", "--apply", "--include", "c.txt")
    assert j4["replacements"] == 2 and open(c, encoding="utf-8").read() == "X X\n", j4
    assert run_json("text_replace.py", "--dir", d, "--find", "[", "--regex", expect=2)["ok"] is False
    assert run_json("text_replace.py", "--dir", os.path.join(d, "nope"), "--find", "x", expect=2)["ok"] is False
    assert run_json("text_replace.py", "--dir", d, "--find", "", expect=2)["ok"] is False


def test_jsonl_report():
    p = tmp("events.jsonl")
    lines = [
        {"status": "ok", "url": "http://a", "meta": {"role": "admin"}},
        {"status": "ok", "url": "http://a", "meta": {"role": "user"}},
        {"status": "fail", "url": "http://b", "meta": {"role": "admin"}},
        "not json",
        "",
        "# comment",
        json.dumps({"status": "ok", "url": "http://b", "meta": {"role": "admin"}}),
    ]
    write(p, "\n".join(x if isinstance(x, str) else json.dumps(x) for x in lines) + "\n")
    j = run_json("jsonl_report.py", "--file", p, "--group-by", "status")
    assert j["ok"] and j["total_lines"] == 5 and j["bad_lines"] == 1 and j["matched"] == 4, j
    assert j["groups"] == [{"key": "ok", "count": 3}, {"key": "fail", "count": 1}], j["groups"]
    j2 = run_json("jsonl_report.py", "--file", p, "--where", "meta.role=admin", "--group-by", "url", "--top", "1", "--sample", "1")
    assert j2["matched"] == 3 and len(j2["groups"]) == 1 and j2["groups"][0] == {"key": "http://b", "count": 2}, j2
    assert len(j2["sample"]) == 1 and j2["sample"][0]["meta"]["role"] == "admin"
    j3 = run_json("jsonl_report.py", "--file", p, "--where", "status=ok", "--where", "meta.role=admin", "--sample", "0")
    assert j3["matched"] == 2 and j3["sample"] == [] and j3["groups"] is None, j3
    assert run_json("jsonl_report.py", "--file", p, "--where", "badcondition", expect=2)["ok"] is False
    assert run_json("jsonl_report.py", "--file", os.path.join(TMP, "none.jsonl"), expect=2)["ok"] is False


def test_port_probe():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    open_port = srv.getsockname()[1]
    # 找一个当前关闭的端口：绑定后立刻关闭
    tmp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp_s.bind(("127.0.0.1", 0))
    closed_port = tmp_s.getsockname()[1]
    tmp_s.close()
    try:
        j = run_json("port_probe.py", "--ports", "%d,%d" % (open_port, closed_port), "--timeout", "0.2", "--workers", "2")
        assert j["ok"] and j["checked"] == 2 and j["open_count"] >= 1, j
        by = {r["port"]: r for r in j["ports"]}
        assert by[open_port]["open"] is True and by[closed_port]["open"] is False, j["ports"]
        assert open_port in j["open"]
    finally:
        srv.close()
    # 解析函数：范围/去重/非法
    sys.path.insert(0, os.path.join(SCRIPTS, "automation"))
    spec = importlib.util.spec_from_file_location("port_probe_mod", os.path.join(SCRIPTS, "automation", "port_probe.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.parse_ports("80,81,81,90-92") == [80, 81, 90, 91, 92]
    for bad in ("0", "70000", "10-5", "abc", "1--2"):
        try:
            mod.parse_ports(bad)
            raise AssertionError("应拒绝非法端口: " + bad)
        except ValueError:
            pass
    assert run_json("port_probe.py", "--ports", "0", expect=2)["ok"] is False
    assert run_json("port_probe.py", "--ports", "10-5", expect=2)["ok"] is False
    assert run_json("port_probe.py", "--ports", "80", "--timeout", "0", expect=2)["ok"] is False


def main():
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed, failed = 0, []
    verbose = "-v" in sys.argv or "--verbose" in sys.argv
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print("PASS  %s" % name)
        except Exception as e:
            failed.append((name, e))
            print("FAIL  %s\n      %s: %s" % (name, type(e).__name__, e))
            if verbose:
                import traceback
                traceback.print_exc()
    print("\n%d passed, %d failed / %d total" % (passed, len(failed), len(tests)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())