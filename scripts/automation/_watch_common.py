#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""_watch_common.py — 定时巡检脚本公共底座（CTFkit · automation · 内部模块，不登记为工具）

第 27 轮重构：把 watch_url / watch_run / watch_due / watch_config / watch_alert / watch_diff /
watch_report / watch_notify / watch_compare / lab_patrol 之间重复的 HTTP 探测、标题提取、指纹、
清单/历史/JSON 读写集中到这里；各脚本仍然可单文件直接运行（import 同目录本模块即可）。
"""
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "CTFkit-auto/1.0 (watch)"
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
FP_FIELDS = ("status", "sha256", "title", "server", "length")
MAX_BODY = 4 * 1024 * 1024


def split_terms(text):
    """逗号（中英文）/分号/空白/换行分隔的词表，保序去重。"""
    out = []
    for part in re.split(r"[\s,，;；]+", text or ""):
        part = part.strip()
        if part and part not in out:
            out.append(part)
    return out


def validate_http_url(url):
    """只接受 http:// 或 https:// 且有主机名的 URL；返回 (ok, 原因)。"""
    try:
        p = urllib.parse.urlparse(url)
    except Exception as e:
        return False, "URL 解析失败: %s" % e
    if p.scheme not in ("http", "https"):
        return False, "只支持 http:// 或 https:// 开头的 URL"
    if not p.netloc:
        return False, "URL 缺少主机名"
    return True, ""


def extract_title(body):
    if not body:
        return ""
    text = body.decode("utf-8", errors="ignore") if isinstance(body, (bytes, bytearray)) else str(body)
    m = TITLE_RE.search(text[:200000])
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120]


def fetch(url, timeout=5.0, method="GET", max_bytes=MAX_BODY):
    """统一 HTTP 探测：返回 (status, body_bytes, headers, error, ms)；永不抛异常。status=0 表示没拿到 HTTP 响应。"""
    t0 = time.time()
    status, body, headers, err = 0, b"", None, ""
    try:
        req = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 0) or resp.getcode()
                headers = resp.headers
                body = resp.read(max_bytes)
        except urllib.error.HTTPError as e:
            status = e.code
            headers = e.headers
            try:
                body = e.read(max_bytes)
            except Exception:
                body = b""
    except Exception as e:
        err = ("%s: %s" % (type(e).__name__, str(e)))[:160]
    return status, body or b"", headers, err, int((time.time() - t0) * 1000)


def probe(url, timeout=5.0, method="GET"):
    """对单个 URL 做一次探测，永远返回完整 dict；status=0 表示没拿到 HTTP 响应。"""
    res = {"url": url, "ok": False, "status": 0, "ms": 0, "length": 0, "sha256": "",
           "title": "", "server": "", "content_type": "", "error": ""}
    status, body, headers, err, ms = fetch(url, timeout=timeout, method=method)
    res["status"] = int(status)
    res["ms"] = ms
    res["error"] = err
    if status > 0:
        res["length"] = len(body)
        res["sha256"] = hashlib.sha256(body).hexdigest()
        if method != "HEAD":
            res["title"] = extract_title(body)
        if headers is not None:
            res["server"] = (headers.get("Server") or "")[:80]
            res["content_type"] = (headers.get("Content-Type") or "")[:80]
        res["ok"] = 200 <= res["status"] < 400
    return res


def fingerprint(res):
    """从 probe 结果抽出用于比对的指纹字段。"""
    return {k: res.get(k) for k in FP_FIELDS}


def load_json(path, label="JSON 文件", required=True):
    if not path or not os.path.exists(path):
        if required:
            raise ValueError("%s 不存在: %s" % (label, path))
        return None
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("%s 不是 JSON 对象: %s" % (label, path))
    return data


def save_json_atomic(path, obj):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def load_watchlist(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("watchlist"), list):
        raise ValueError("清单文件格式不对：需要 {\"watchlist\": [...]}")
    return data["watchlist"]


def load_history(path):
    """读 JSONL 历史：返回 (events, skipped_lines)；坏行/缺 url 行计入 skipped。"""
    events, skipped = [], 0
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except Exception:
                skipped += 1
                continue
            if not isinstance(ev, dict) or not ev.get("url"):
                skipped += 1
                continue
            events.append(ev)
    return events, skipped