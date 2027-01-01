# -*- coding: utf-8 -*-
"""CTFkit 2.0 beta2 Web 利用脚本公共小工具（只依赖标准库）。

约定：每个利用/扫描脚本都支持 `--json PATH`，把结果对象写到文件（stdout 仍打印人类可读日志），
Rust Runner 会把 `--json` 自动替换成工作区内文件路径并在运行后读取它回填事实黑板。

结果对象统一字段：
    ok / kind / url / param / payload / evidence / flag
    steps: [{"method","url","body","headers"}]  # 复现请求（导出 exp.py 用）
"""
import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

FLAG_RE = re.compile(
    r"(?i)(?:picoctf|sun|flag|ctf|key|nssctf|isctf|dasctf|ctfhub|sctf|suctf|n1ctf|lilctf|newstar|buaa|hgame|geek|nctf|sekaictf|buckeye)\{[^}\r\n]{1,200}\}"
)


def find_flags(text):
    out = []
    for m in FLAG_RE.finditer(text or ""):
        if m.group(0) not in out:
            out.append(m.group(0))
    return out


def _soft(v):
    out = []
    for ch in v:
        o = ord(ch)
        if ch == " ":
            out.append("%20")
        elif o < 0x20 or o == 0x7f:
            out.append("%%%02X" % o)
        else:
            out.append(ch)
    return "".join(out)


def build_url(url, param, value):
    """把 url 里 param 的值换成 value（保留其它参数）。
    value 含 % 时视为已手工编码（无字母数字 payload 用），只补空格/控制字符。"""
    p = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    out, hit = [], False
    for k, v in pairs:
        if k == param:
            out.append((k, value))
            hit = True
        else:
            out.append((k, v))
    if not hit:
        out.append((param, value))
    parts = []
    for k, v in out:
        ek = urllib.parse.quote(k, safe="")
        if isinstance(v, str) and "%" in v:
            parts.append(ek + "=" + _soft(v))
        else:
            parts.append(ek + "=" + urllib.parse.quote(v, safe=""))
    q = "&".join(parts)
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, q, p.fragment))


def classify_net_error(exc):
    """传输层错误分类：timeout | connection_refused | dns | unreachable | network（HTTP 4xx/5xx 不走这里）。"""
    import socket
    s = (str(exc) or "").lower()
    if isinstance(exc, (socket.timeout, TimeoutError)) or "timed out" in s or "timeout" in s:
        return "timeout"
    if isinstance(exc, ConnectionRefusedError) or any(k in s for k in ("connection refused", "actively refused", "econnrefused", "10061")):
        return "connection_refused"
    if isinstance(exc, socket.gaierror) or any(k in s for k in ("name or service not known", "getaddrinfo", "nodename nor servname", "temporary failure in name resolution", "no such host", "errno -2", "errno -3")):
        return "dns"
    if any(k in s for k in ("network is unreachable", "no route to host", "host is down", "unreachable")):
        return "unreachable"
    return "network"


def request(url, method="GET", body=None, headers=None, timeout=15):
    h = {"User-Agent": "CTFkit-2.0-beta2"}
    h.update(headers or {})
    data = body.encode("utf-8", "replace") if isinstance(body, str) else body
    t0 = time.time()
    req = urllib.request.Request(url, data=data, headers=h, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, raw, dict(r.headers), time.time() - t0
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        return e.code, raw, dict(e.headers), time.time() - t0
    except Exception as e:  # noqa: BLE001
        kind = classify_net_error(e)
        msg = "[net:%s] %s" % (kind, e)
        print("[net:%s] 请求失败: %s (%s)" % (kind, url[:120], e), file=sys.stderr)
        return 0, msg, {}, time.time() - t0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_noredirect(url, method="GET", body=None, headers=None, timeout=15):
    """不跟随 3xx 的请求（CRLF 响应头注入的 flag/证据常在被 302 响应头里）。"""
    h = {"User-Agent": "CTFkit-2.0-rc1"}
    h.update(headers or {})
    data = body.encode("utf-8", "replace") if isinstance(body, str) else body
    t0 = time.time()
    req = urllib.request.Request(url, data=data, headers=h, method=method.upper())
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, raw, dict(r.headers), time.time() - t0
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        return e.code, raw, dict(e.headers or {}), time.time() - t0
    except Exception as e:  # noqa: BLE001
        kind = classify_net_error(e)
        msg = "[net:%s] %s" % (kind, e)
        print("[net:%s] 请求失败: %s (%s)" % (kind, url[:120], e), file=sys.stderr)
        return 0, msg, {}, time.time() - t0


def header_text(headers):
    return "\n".join("%s: %s" % (k, v) for k, v in (headers or {}).items())


def find_flags_in_headers(headers):
    out = []
    for k, v in (headers or {}).items():
        for f in find_flags("%s: %s" % (k, v)):
            if f not in out:
                out.append(f)
    return out


def write_scan(args, rows):
    """扫描工具统一 JSON 输出：{"rows":[...]}（与 web_scan_contract 的 rows[0].* 契约一致）。"""
    path = getattr(args, "json_out", "")
    if path:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"rows": rows}, f, ensure_ascii=False, indent=1)
    if not getattr(args, "quiet", False):
        if rows:
            print("[+] 命中 %d 条：%s" % (len(rows), rows[0].get("name") or rows[0].get("cat") or "hit"))
        else:
            print("[-] 未命中")


def parse_headers(items):
    h = {}
    for item in items or []:
        if ":" in item:
            k, v = item.split(":", 1)
            h[k.strip()] = v.strip()
    return h


def common_parser(desc, with_url=True):
    ap = argparse.ArgumentParser(description=desc)
    if with_url:
        ap.add_argument("--url", required=True, help="目标 URL")
    ap.add_argument("--param", default="", help="注入参数名（默认取 URL 第一个参数）")
    ap.add_argument("--cookie", default="", help="Cookie")
    ap.add_argument("--header", action="append", default=[], help="附加请求头 K:V，可重复")
    ap.add_argument("--timeout", type=float, default=15.0, help="单次超时秒")
    ap.add_argument("--json", dest="json_out", default="", help="结果写入的 JSON 文件（由 CTFkit Runner 填充）")
    ap.add_argument("--quiet", action="store_true", help="少打印")
    return ap


def headers_from(a):
    h = parse_headers(a.header)
    if getattr(a, "cookie", ""):
        h["Cookie"] = a.cookie
    return h


def pick_param(url, param=""):
    if param:
        return param.split(",")[0].strip()
    pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)
    return pairs[0][0] if pairs else ""


def base_value(url, param):
    pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)
    for k, v in pairs:
        if k == param:
            return v
    return ""


def write_result(args, obj):
    path = getattr(args, "json_out", "")
    if path:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
    if not getattr(args, "quiet", False):
        flag = obj.get("flag")
        if flag:
            print("[+] FLAG: %s" % flag)
        elif obj.get("ok"):
            print("[+] %s" % (obj.get("evidence") or "done")[:200])
        else:
            print("[-] %s" % (obj.get("evidence") or "no flag")[:200])


def inject_value(url, param, value, method="GET", data=None):
    """GET 时替换 URL 查询参数；POST 表单时替换 data 里的同名字段。"""
    if method.upper() == "POST" and data:
        pairs = urllib.parse.parse_qsl(data, keep_blank_values=True)
        out, hit = [], False
        for k, v in pairs:
            if k == param:
                out.append((k, value))
                hit = True
            else:
                out.append((k, v))
        if not hit:
            out.append((param, value))
        return url, urllib.parse.urlencode(out, doseq=True)
    return build_url(url, param, value), (data or "")


def make_result(kind, url, param, payload, evidence, flag=None, ok=None, steps=None, **extra):
    if ok is None:
        ok = bool(flag)
    steps = steps or []
    final_url = extra.pop("final_url", steps[-1]["url"] if steps else url)
    obj = {
        "ok": bool(ok),
        "kind": kind,
        "url": url,
        "param": param,
        "payload": payload,
        "evidence": (evidence or "")[:600],
        "flag": flag or "",
        "final_url": final_url,
        "steps": steps,
    }
    obj.update(extra)
    return obj


def first_flag(texts):
    for t in texts:
        fs = find_flags(t)
        if fs:
            return fs[0]
    return ""