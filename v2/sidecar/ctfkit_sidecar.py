#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTFkit 2.0 beta2 Python sidecar。

职责（与 Rust core 的分工）：
- 只负责“执行”：跑现有 Python 工具脚本 / 用户 Python·JavaScript 脚本，收集 stdout/stderr/退出码/耗时，
  从 stdout 里提取最后一个顶层 JSON 对象（对应工具 `--json` 输出）。
- 不做事实映射、不做白名单、不做工作区管理（这些在 Rust core）。

协议：命令行子命令 + stdin JSON，stdout 输出 JSON。
    python3 ctfkit_sidecar.py exec        <<< {"script": "...", "argv": [], "cwd": "...", "timeout_s": 120}
    python3 ctfkit_sidecar.py run-script  <<< {"lang": "python|javascript", "code": "...", "name": "exp.py", "cwd": "...", "timeout_s": 120}
    python3 ctfkit_sidecar.py probe       <<< {}
    python3 ctfkit_sidecar.py llm         <<< {"provider": "openai|ollama|llamacpp", "endpoint": "...", "model": "...", "messages": [...], "timeout_s": 60}
"""
import json
import os
import shutil
import subprocess
import sys
import time


def _decode(b):
    if b is None:
        return ""
    if isinstance(b, str):
        return b
    return b.decode("utf-8", "replace")


def extract_last_json_object(text):
    """从带人类可读日志的 stdout 里提取最后一个顶层 JSON 对象。

    工具 `--json` 输出可能混着 `[+] 基线 200` 这类日志；且嵌套 JSON 也可能独占一行。
    策略：对每个处于行首的 '{' 尝试 raw_decode，取“结束位置最靠后（并列取跨度最长）”的 dict。
    """
    if not text:
        return None
    dec = json.JSONDecoder()
    best = None  # (end, span, obj)
    n = len(text)
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        if i > 0 and text[i - 1] not in "\n\r":
            continue
        try:
            obj, end = dec.raw_decode(text, i)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        key = (end, end - i)
        if best is None or key > (best[0], best[1]):
            best = (end, end - i, obj)
    return best[2] if best else None


def _run(cmd, cwd, timeout_s, env=None):
    t0 = time.time()
    timed_out = False
    stdout = stderr = ""
    exit_code = -1
    err = None
    try:
        p = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            timeout=timeout_s if timeout_s and timeout_s > 0 else None,
            env=env,
        )
        stdout = _decode(p.stdout)
        stderr = _decode(p.stderr)
        exit_code = p.returncode
    except subprocess.TimeoutExpired as e:
        timed_out = True
        stdout = _decode(e.stdout)
        stderr = _decode(e.stderr)
        exit_code = 124
        err = f"执行超时（>{timeout_s}s）"
    except FileNotFoundError as e:
        exit_code = 127
        err = f"找不到可执行文件：{cmd[0]}（{e}）"
    except Exception as e:  # noqa: BLE001
        exit_code = 1
        err = f"执行失败：{e}"
    return {
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "duration_ms": int((time.time() - t0) * 1000),
        "json": extract_last_json_object(stdout),
        "error": err,
        "timed_out": timed_out,
    }


def _env():
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


def cmd_exec(req):
    script = req.get("script", "")
    argv = req.get("argv") or []
    cwd = req.get("cwd") or os.getcwd()
    timeout_s = req.get("timeout_s", 120)
    if not script or not os.path.isfile(script):
        return {
            "exit_code": 127,
            "stdout": "",
            "stderr": f"脚本不存在: {script}",
            "duration_ms": 0,
            "json": None,
            "error": f"脚本不存在: {script}",
            "timed_out": False,
        }
    cmd = [sys.executable, script] + [str(a) for a in argv]
    return _run(cmd, cwd, timeout_s, env=_env())


def cmd_run_script(req):
    lang = (req.get("lang") or "python").lower()
    code = req.get("code") or ""
    name = req.get("name") or ("exp.py" if lang.startswith("py") else "solve.js")
    cwd = req.get("cwd") or os.getcwd()
    timeout_s = req.get("timeout_s", 120)
    scripts_dir = os.path.join(cwd, "scripts")
    os.makedirs(scripts_dir, exist_ok=True)
    # 防目录穿越：只取文件名
    safe = os.path.basename(name) or ("exp.py" if lang.startswith("py") else "solve.js")
    path = os.path.join(scripts_dir, safe)
    with open(path, "w", encoding="utf-8") as f:
        f.write(code)

    if lang.startswith("py"):
        cmd = [sys.executable, path]
        return _run(cmd, cwd, timeout_s, env=_env())

    node = shutil.which("node")
    if not node:
        msg = (
            "未检测到 Node.js 运行时，无法运行 JavaScript 用户脚本。"
            "安装命令：Windows: winget install OpenJS.NodeJS.LTS ｜ macOS: brew install node ｜ Linux: sudo apt install nodejs"
        )
        return {
            "exit_code": 127,
            "stdout": "",
            "stderr": msg,
            "duration_ms": 0,
            "json": None,
            "error": msg,
            "timed_out": False,
        }
    cmd = [node, path]
    return _run(cmd, cwd, timeout_s, env=_env())


def cmd_llm(req):
    """OpenAI 兼容 Chat Completions 调用（标准库 urllib，不引入额外依赖）。

    请求：{"endpoint","model","api_key","api_key_env","temperature","messages","timeout_s","provider"}
    返回：{"ok": true, "content": "...", "parsed": {...}, "model": "...", "usage": {...}} 或 {"ok": false, "error": "..."}
    说明：LLM 只是可选增强 / 用户显式开启的 AI 助手；未配置 endpoint / API Key 或网络失败时返回 ok=false。
    """
    import urllib.request
    import urllib.error

    endpoint = str(req.get("endpoint") or "").strip()
    if not endpoint:
        return {"ok": False, "error": "未配置 LLM endpoint"}
    url = endpoint.rstrip("/")
    if url.endswith("/chat/completions"):
        pass
    elif url.endswith("/v1"):
        url += "/chat/completions"
    else:
        url += "/v1/chat/completions"
    provider = str(req.get("provider") or "").strip().lower()
    key = req.get("api_key") or ""
    if not key:
        env_name = req.get("api_key_env") or ""
        if env_name:
            key = os.environ.get(env_name, "")
    if not key:
        for env_name in ("CTFKIT_LLM_API_KEY", "OPENAI_API_KEY", "DEEPSEEK_API_KEY"):
            key = os.environ.get(env_name, "")
            if key:
                break
    is_local = (
        provider in ("ollama", "llamacpp", "llama.cpp", "local")
        or any(h in url for h in ("127.0.0.1", "localhost", "0.0.0.0", "[::1]"))
    )
    if not key and not is_local:
        return {"ok": False, "error": "未配置 LLM API Key（可填 api_key / 环境变量 / 对本地 Ollama·llama.cpp 留空）"}
    payload = {
        "model": req.get("model") or "gpt-4o-mini",
        "messages": req.get("messages") or [],
        "temperature": req.get("temperature", 0.2),
        "stream": False,
    }
    try:
        timeout = float(req.get("timeout_s", 20) or 20)
        timeout = max(3.0, min(timeout, 180.0))
    except Exception:
        timeout = 20.0
    http_req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {key}"} if key else {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(http_req, timeout=timeout) as resp:
            body = _decode(resp.read())
    except urllib.error.HTTPError as e:
        detail = _decode(e.read())[:500]
        return {"ok": False, "error": f"HTTP {e.code}: {detail}", "url": url}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"LLM 请求失败: {e}", "url": url}
    try:
        obj = json.loads(body)
        content = obj["choices"][0]["message"]["content"]
    except Exception:  # noqa: BLE001
        return {"ok": False, "error": "LLM 响应格式非 OpenAI 兼容", "url": url, "raw": body[:1000]}
    parsed = extract_last_json_object(content) or {}
    if not parsed:
        try:
            parsed = json.loads(content)
        except Exception:  # noqa: BLE001
            parsed = {}
    return {
        "ok": True,
        "content": content,
        "parsed": parsed,
        "url": url,
        "model": payload["model"],
        "usage": obj.get("usage") if isinstance(obj, dict) else None,
    }


def cmd_probe(_req):
    def _v(cmd):
        exe = shutil.which(cmd[0])
        if not exe:
            return {"found": False, "binary": cmd[0], "version": None}
        try:
            out = subprocess.run(cmd, capture_output=True, timeout=10)
            v = _decode(out.stdout or out.stderr).strip().splitlines()[0]
            return {"found": True, "binary": exe, "version": v}
        except Exception as e:  # noqa: BLE001
            return {"found": False, "binary": cmd[0], "version": None, "error": str(e)}

    return {
        "ok": True,
        "python": _v([sys.executable, "--version"]),
        "node": _v(["node", "--version"]),
        "platform": sys.platform,
        "install_hints": {
            "python": "Windows: winget install Python.Python.3.12 ｜ macOS: brew install python@3.12 ｜ Linux: sudo apt install python3",
            "node": "可选（仅 JS 用户脚本需要）｜ Windows: winget install OpenJS.NodeJS.LTS ｜ macOS: brew install node ｜ Linux: sudo apt install nodejs",
        },
    }


def main():
    sub = sys.argv[1] if len(sys.argv) > 1 else ""
    raw = sys.stdin.read() if not sys.stdin.isatty() else "{}"
    try:
        req = json.loads(raw) if raw.strip() else {}
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": f"请求不是合法 JSON: {e}"}, ensure_ascii=False))
        sys.exit(2)
    if sub == "exec":
        out = cmd_exec(req)
    elif sub == "run-script":
        out = cmd_run_script(req)
    elif sub == "probe":
        out = cmd_probe(req)
    elif sub == "llm":
        out = cmd_llm(req)
    else:
        out = {"error": f"未知子命令: {sub}（可用：exec / run-script / probe / llm）"}
        print(json.dumps(out, ensure_ascii=False))
        sys.exit(2)
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()