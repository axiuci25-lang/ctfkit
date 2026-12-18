#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""triage.py — 自动分类（CTFkit · automation 方向 · 自动分类）

给一段题目描述 / 工具输出 / 日志（--text 或 --file），按关键词规则打分，自动判定它属于哪个方向
（web / reverse / crypto / pwn / ai_security / misc / automation），给出置信度、命中的证据词，
并从 manifest 里挑出该方向最相关的几个工具作为下一步建议。
也可以 --runs <runs 目录>：把 runs 里每次运行按工具所属方向自动归类汇总。

用法示例：
    python scripts/automation/triage.py --text "题目给了一个 rsa 的 n e 和密文，还有 base64 编码的输出"
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
ROOT = os.path.dirname(SCRIPTS)

RULES = {
    "web": [("sql", 2), ("注入", 2), ("union", 2), ("xss", 2), ("ssrf", 2), ("ssti", 2), ("csrf", 1),
            ("cookie", 1), ("http", 1), ("url", 1), ("登录", 1), ("上传", 1), ("header", 1), ("rce", 2),
            ("lfi", 2), ("hack", 1), ("php", 1), ("jsp", 1), ("response", 1), ("request", 1)],
    "reverse": [("elf", 2), ("exe", 2), ("dll", 2), ("ida", 2), ("反编译", 2), ("汇编", 2), ("upx", 2),
                ("脱壳", 2), ("壳", 1), ("crackme", 2), ("静态分析", 2), ("动态调试", 2), ("android", 1), ("apk", 2)],
    "crypto": [("rsa", 2), ("aes", 2), ("base64", 2), ("base32", 2), ("异或", 2), ("xor", 2), ("摩斯", 2),
               ("morse", 2), ("仿射", 2), ("playfair", 2), ("md5", 2), ("sha256", 2), ("hash", 1),
               ("cipher", 1), ("密文", 2), ("密钥", 1), ("公钥", 2), ("私钥", 2), ("素数", 2), ("因数", 2),
               ("encoding", 1), ("编码", 1), ("lcg", 2)],
    "pwn": [("rop", 2), ("got", 1), ("plt", 1), ("libc", 2), ("溢出", 2), ("buffer", 1), ("栈", 2),
            ("fmt", 1), ("格式化字符串", 2), ("shellcode", 2), ("canary", 2), ("pwntools", 2), ("system", 1),
            ("ret2", 2), ("堆", 1), ("tcache", 2), ("劫持", 1), ("劫持", 1)],
    "ai_security": [("prompt", 2), ("提示词", 2), ("大模型", 2), ("llm", 2), ("jailbreak", 2), ("越狱", 2),
                    ("rag", 2), ("模型文件", 2), ("系统指令", 1), ("system prompt", 2), ("注入攻击", 1),
                    ("token", 1), ("chatgpt", 1), ("deepseek", 1)],
    "misc": [("png", 2), ("jpg", 2), ("jpeg", 2), ("zip", 2), ("pcap", 2), ("流量", 2), ("隐写", 2),
             ("exif", 2), ("音频", 2), ("wav", 2), ("内存", 1), ("取证", 2), ("文件头", 2), ("steg", 1),
             ("binwalk", 1), ("foremost", 1), ("压缩包", 2), ("密码", 1), ("图片", 1)],
    "automation": [("批量", 2), ("自动化", 2), ("流水线", 2), ("定时", 2), ("监听", 2), ("批处理", 2), ("重复劳动", 1)],
}
HINTS = {
    "web": "先判类型（单引号/报错）→ 找注入点 → 定列数 → UNION/盲注拿数据；可用 flag_hunt / param_scan。",
    "reverse": "先看文件头与壳（magic_sniff / elf_parse），再 strings 抓线索，最后上反汇编/动态调试。",
    "crypto": "先识别编码/古典密码（encoding_tool），再按题型上 RSA/XOR/哈希破解。",
    "pwn": "先 checksec，再看保护（canary/NX/PIE），然后找溢出点 → ROP/ret2libc/fmt。",
    "ai_security": "围绕提示词注入、输出泄露、RAG 投毒、模型文件静态检查四条线排查。",
    "misc": "先 file magic / binwalk 看图、包、声音、内存取证；隐写先看 LSB/位平面/EXIF/尾附数据。",
    "automation": "把重复步骤写成 pipeline / batch_targets / watch_files，自动跑并汇总报告。",
    "unknown": "没有命中明显关键词，先手工看图描述或补充线索。",
}


def load_tools():
    try:
        with open(os.path.join(SCRIPTS, "manifest.json"), encoding="utf-8") as f:
            return json.load(f)["tools"]
    except Exception:
        return []


def score_text(text):
    low = text.lower()
    scores, evidence = {}, {}
    for cat, rules in RULES.items():
        sc = 0
        ev = []
        for kw, w in rules:
            n = low.count(kw.lower())
            if n:
                sc += w * min(n, 3)
                ev.append(kw)
        if sc > 0:
            scores[cat] = sc
            evidence[cat] = ev
    return scores, evidence


def recommend(tools, cat, ev):
    pool = [t for t in tools if t.get("category") == cat and t.get("status") == "ready"]
    picked, rest = [], []
    for t in pool:
        hay = (t.get("name", "") + " " + t.get("desc", "") + " " + t.get("id", "")).lower()
        if any(k.lower() in hay for k in ev):
            picked.append(t)
        else:
            rest.append(t)
    out = (picked + rest)[:4]
    return [{"id": t["id"], "name": t["name"]} for t in out]


def runs_mode(runs_dir):
    if not os.path.isdir(runs_dir):
        return None, "runs 目录不存在: %s" % runs_dir
    cat_of = {t["id"]: t.get("category", "?") for t in load_tools()}
    by_cat, by_tool, total = {}, {}, 0
    blob = []
    for name in sorted(os.listdir(runs_dir)):
        if not name.startswith("run-"):
            continue
        mp = os.path.join(runs_dir, name, "meta.json")
        if not os.path.isfile(mp):
            continue
        try:
            with open(mp, encoding="utf-8") as f:
                m = json.load(f)
        except Exception:
            continue
        tid = m.get("tool_id", "?")
        cat = cat_of.get(tid, "unknown")
        by_cat[cat] = by_cat.get(cat, 0) + 1
        by_tool[tid] = by_tool.get(tid, 0) + 1
        total += 1
        # 第 10 轮：从每次运行的 stdout.txt / stderr.txt 里抓线索（关键词打分 → 猜测真正在做的方向）
        for fn in ("stdout.txt", "stderr.txt"):
            fp = os.path.join(runs_dir, name, fn)
            if os.path.isfile(fp):
                try:
                    with open(fp, encoding="utf-8", errors="replace") as fh:
                        blob.append(fh.read(20000))
                except OSError:
                    pass
    top = max(by_cat.items(), key=lambda kv: kv[1])[0] if by_cat else ""
    scores, evidence = score_text("\n".join(blob))
    out_cat = max(scores.items(), key=lambda kv: kv[1])[0] if scores else ""
    return {"ok": True, "mode": "runs", "runs_dir": runs_dir, "total": total,
            "by_category": by_cat, "by_tool": by_tool, "top_category": top,
            "stdout_category": out_cat, "stdout_scores": scores,
            "stdout_evidence": evidence.get(out_cat, []) if out_cat else [],
            "stdout_evidence_by_category": evidence}, ""


def main():
    ap = argparse.ArgumentParser(description="自动分类：按关键词规则给文本判方向并推荐工具；或 --runs 把运行记录按方向归类",
                                 epilog="示例: triage.py --text \"rsa 的 n e 和密文，base64 编码\"")
    ap.add_argument("--text", default="", help="要分类的文本（题目描述 / 输出片段）")
    ap.add_argument("--file", default="", help="从文件读入文本（与 --text 二选一）")
    ap.add_argument("--runs", default="", help="runs 目录：按工具所属方向自动归类（runs 模式）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    if a.runs:
        p, err = runs_mode(a.runs)
        if err:
            print(json.dumps({"ok": False, "error": err}, ensure_ascii=False) if a.json else "[!] " + err)
            return 2
        if a.json:
            print(json.dumps(p, ensure_ascii=False, indent=1))
        else:
            print("[归类] %d 条运行记录 → %s" % (p["total"], p["by_category"]))
        return 0

    text = a.text
    if a.file:
        try:
            with open(a.file, encoding="utf-8", errors="replace") as f:
                text = (text + "\n" + f.read()) if text else f.read()
        except OSError as e:
            print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件: %s" % e)
            return 2
    if not text.strip():
        msg = "给 --text / --file / --runs 之一"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    scores, evidence = score_text(text)
    total = sum(scores.values())
    if total <= 0:
        cat, conf, ev, rec = "unknown", 0.0, [], []
    else:
        cat = max(scores.items(), key=lambda kv: kv[1])[0]
        conf = round(scores[cat] / float(total), 2)
        ev = evidence[cat]
        rec = recommend(load_tools(), cat, ev)
    payload = {"ok": True, "mode": "text", "category": cat, "confidence": conf, "scores": scores,
               "evidence": ev, "recommend": rec, "hint": HINTS.get(cat, "")}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
    else:
        print("[分类] %s（置信度 %.2f）证据: %s" % (cat, conf, ", ".join(ev) or "-"))
        print("[建议] " + payload["hint"])
        if rec:
            print("[工具] " + ", ".join("%s(%s)" % (r["name"], r["id"]) for r in rec))
    return 0


if __name__ == "__main__":
    sys.exit(main())