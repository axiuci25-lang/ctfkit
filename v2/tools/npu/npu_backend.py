#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTFkit 2.0 canary3 本地 NPU 模型后端（可选增强，不阻塞确定性算法）。

子命令（stdin JSON -> stdout JSON）：
  probe           探测 NPU 硬件 / OpenVINO / OpenVINO GenAI / ONNX Runtime OpenVINO EP
  llm             本机 OpenVINO GenAI 小模型反思/候选生成（优先 NPU，可回退 GPU/CPU）
  semantic-score  轻量语义模型给候选假设 / payload 打分（ONNX+OpenVINO EP；缺模型时词面回退）

设计边界：只产生“建议/先验分”，不判 flag、不替代证据探测；任何异常都返回 ok=false，
由 Rust 算法引擎回退纯算法继续执行。
"""
import importlib.util
import json
import math
import os
import platform
import re
import subprocess
import sys
import time

# 与 onnxruntime-openvino 1.24.1 实测兼容的版本组合（OpenVINO 2026.x 与 ORT 1.24 ABI 不兼容）。
NPU_INSTALL_HINT = (
    "pip install openvino==2025.4.1 openvino-genai==2025.4.1.0 "
    "onnxruntime-openvino==1.24.1 tokenizers"
)


def _decode(b):
    if b is None:
        return ""
    if isinstance(b, str):
        return b
    for enc in ("utf-8", "gbk", "cp936"):
        try:
            return b.decode(enc)
        except Exception:
            continue
    return b.decode("utf-8", "replace")


def _find_spec(name):
    try:
        return importlib.util.find_spec(name) is not None
    except Exception:
        return False


def _pkg_version(name):
    try:
        import importlib.metadata as md
        return md.version(name)
    except Exception:
        return None


def detect_hardware():
    """返回 (found, names, source)。只做只读探测，不依赖第三方包。"""
    sysname = platform.system()
    names = []
    if sysname == "Windows":
        try:
            cmd = [
                "powershell", "-NoProfile", "-Command",
                "Get-PnpDevice -Class ComputeAccelerator -Status OK | "
                "Select-Object -ExpandProperty FriendlyName",
            ]
            p = subprocess.run(cmd, capture_output=True, timeout=8)
            for line in _decode(p.stdout).splitlines():
                line = line.strip()
                if line and line not in names:
                    names.append(line)
            return bool(names), names, "Get-PnpDevice:ComputeAccelerator"
        except Exception as e:  # noqa: BLE001
            return False, [], f"windows-probe-error:{e}"
    if sysname == "Linux":
        try:
            if os.path.isdir("/sys/class/accel"):
                for entry in sorted(os.listdir("/sys/class/accel")):
                    names.append(entry)
            if not names:
                # 常见 Intel NPU 驱动：intel_vpu / intel_npu / accel
                for drv in ("intel_vpu", "intel_npu", "accel"):
                    if os.path.isdir(f"/sys/class/{drv}") or os.path.isdir(f"/sys/bus/pci/drivers/{drv}"):
                        names.append(drv)
            devs = [d for d in ("/dev/accel", "/dev/dri") if os.path.exists(d)]
            if names or devs:
                return True, names or ["accel-device"], "sysfs"
        except Exception as e:  # noqa: BLE001
            return False, [], f"linux-probe-error:{e}"
        return False, [], "sysfs"
    return False, [], f"unsupported:{sysname}"


def probe_openvino():
    info = {
        "openvino_installed": _find_spec("openvino"),
        "genai_installed": _find_spec("openvino_genai"),
        "onnxruntime_installed": _find_spec("onnxruntime"),
        "tokenizers_installed": _find_spec("tokenizers"),
        "openvino_version": None,
        "genai_version": None,
        "onnxruntime_version": _pkg_version("onnxruntime"),
        "openvino_devices": [],
        "onnxruntime_providers": [],
        "error": None,
    }
    if info["openvino_installed"]:
        try:
            import openvino as ov  # type: ignore
            info["openvino_version"] = getattr(ov, "__version__", None)
            try:
                info["openvino_devices"] = [str(d) for d in ov.Core().available_devices]
            except Exception as e:  # noqa: BLE001
                info["error"] = f"openvino devices probe: {e}"
        except Exception as e:  # noqa: BLE001
            info["error"] = f"openvino import: {e}"
    if info["genai_installed"]:
        info["genai_version"] = _pkg_version("openvino-genai") or _pkg_version("openvino_genai")
    if info["onnxruntime_installed"]:
        try:
            import onnxruntime as ort  # type: ignore
            info["onnxruntime_providers"] = list(ort.get_available_providers())
            info["onnxruntime_version"] = getattr(ort, "__version__", info["onnxruntime_version"])
        except Exception as e:  # noqa: BLE001
            info["error"] = ((info["error"] + "; ") if info["error"] else "") + f"onnxruntime import: {e}"
    return info


def cmd_probe(_req):
    found, names, source = detect_hardware()
    ov = probe_openvino()
    devices = ov.get("openvino_devices") or []
    npu_seen = "NPU" in devices or any("NPU" in d.upper() for d in devices)
    # 有硬件但 OpenVINO 尚未安装时，available=False 但 hardware_found=True，设置页显示安装引导
    available = bool(found and npu_seen)
    name = names[0] if names else (devices[0] if devices else None)
    hints = []
    ov_ready = bool(ov["openvino_installed"] and ov["genai_installed"])
    ort_ep_ready = (
        bool(ov["onnxruntime_installed"])
        and "OpenVINOExecutionProvider" in (ov["onnxruntime_providers"] or [])
    )
    if not (ov_ready and ort_ep_ready and ov["tokenizers_installed"]):
        hints.append(NPU_INSTALL_HINT)
    install_hint = "；".join(hints) if hints else None
    return {
        "ok": True,
        "hardware_found": bool(found),
        "hardware_names": names,
        "hardware_source": source,
        "available": available,
        "name": name,
        "device": "NPU" if available else None,
        "vendor": "Intel" if (names and any("intel" in n.lower() or "boost" in n.lower() for n in names)) or npu_seen else None,
        "devices": devices,
        "openvino_installed": ov["openvino_installed"],
        "openvino_version": ov["openvino_version"],
        "genai_installed": ov["genai_installed"],
        "genai_version": ov["genai_version"],
        "onnxruntime_installed": ov["onnxruntime_installed"],
        "onnxruntime_version": ov["onnxruntime_version"],
        "onnxruntime_providers": ov["onnxruntime_providers"],
        "tokenizers_installed": ov["tokenizers_installed"],
        "install_hint": install_hint,
        "model_hint": "LLM 模型目录需为 OpenVINO IR（optimum-cli export openvino --model Qwen/Qwen2.5-1.5B-Instruct --weight-format int4 <dir>）；语义模型用 sentence-embedding ONNX + tokenizer.json",
        "error": ov.get("error"),
    }


def pick_device(requested, devices):
    """返回 (device, fallback, fallback_reason)。"""
    req = (requested or "auto").strip().upper()
    avail = [str(d).upper() for d in (devices or [])]
    if req in ("AUTO", "", "NPU", "GPU", "CPU"):
        if req == "AUTO" or not req:
            for cand in ("NPU", "GPU", "CPU"):
                if cand in avail:
                    return cand, False, None
            return "CPU", True, "OpenVINO 未列出可用加速设备，回退 CPU"
        if req == "CPU":
            return "CPU", False, None
        if req in avail:
            return req, False, None
        if "CPU" in avail or not avail:
            return "CPU", True, f"请求设备 {req} 不可用（OpenVINO devices={avail}），回退 CPU"
        return avail[0], True, f"请求设备 {req} 不可用，回退 {avail[0]}"
    return "CPU", True, f"未知设备 {requested}，回退 CPU"


def _extract_prompt(messages):
    parts = []
    for m in messages or []:
        role = m.get("role", "user")
        content = m.get("content", "")
        parts.append(f"[{role}]\n{content}" if role != "user" else content)
    return "\n\n".join(str(p) for p in parts)


def _extract_last_json(text):
    dec = json.JSONDecoder()
    best = None
    for i, ch in enumerate(text or ""):
        if ch != "{":
            continue
        try:
            obj, end = dec.raw_decode(text, i)
        except Exception:
            continue
        if isinstance(obj, dict) and (best is None or end > best[0]):
            best = (end, obj)
    return best[1] if best else {}


def cmd_llm(req):
    t0 = time.time()
    model_path = str(req.get("model_path") or "").strip()
    if not model_path or not os.path.isdir(model_path):
        return {"ok": False, "error": "未配置有效的本地 LLM 模型目录（OpenVINO IR）", "backend": "none", "latency_ms": int((time.time() - t0) * 1000)}
    if not _find_spec("openvino_genai"):
        return {
            "ok": False,
            "error": f"未安装 openvino-genai：{NPU_INSTALL_HINT}（安装后重启 CTFkit）",
            "backend": "none", "latency_ms": int((time.time() - t0) * 1000),
        }
    try:
        import openvino_genai as ov_genai  # type: ignore
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"import openvino_genai 失败: {e}", "backend": "none", "latency_ms": int((time.time() - t0) * 1000)}

    devices = []
    try:
        import openvino as ov  # type: ignore
        devices = [str(d) for d in ov.Core().available_devices]
    except Exception:
        devices = []
    device, fallback, fallback_reason = pick_device(req.get("device") or "auto", devices)
    prompt = _extract_prompt(req.get("messages"))
    max_tokens = int(req.get("max_new_tokens") or 256)
    max_tokens = max(32, min(max_tokens, 768))
    temperature = float(req.get("temperature") or 0.2)
    model_name = os.path.basename(os.path.normpath(model_path))
    last_err = None
    tried = []
    for dev in [device] + (["CPU"] if device != "CPU" else []):
        tried.append(dev)
        try:
            pipe = ov_genai.LLMPipeline(model_path, dev)
            try:
                gen_cfg = ov_genai.GenerationConfig(max_new_tokens=max_tokens, temperature=temperature)
                out = pipe.generate(prompt, gen_cfg)
            except Exception:
                out = pipe.generate(prompt, max_new_tokens=max_tokens)
            if hasattr(out, "texts") and out.texts:
                content = out.texts[0]
            elif isinstance(out, str):
                content = out
            else:
                content = str(out)
            parsed = _extract_last_json(content)
            return {
                "ok": True,
                "content": content,
                "parsed": parsed,
                "backend": "openvino",
                "device": dev,
                "model": model_name,
                "latency_ms": int((time.time() - t0) * 1000),
                "fallback": bool(fallback or dev != device),
                "fallback_reason": fallback_reason if dev == device else f"{device} 初始化/生成失败，回退 CPU：{last_err}",
                "tried_devices": tried,
            }
        except Exception as e:  # noqa: BLE001
            last_err = e
            continue
    return {
        "ok": False,
        "error": f"本地 OpenVINO LLM 调用失败（{device}/CPU 均失败）: {last_err}",
        "backend": "openvino", "device": device, "model": model_name,
        "latency_ms": int((time.time() - t0) * 1000), "tried_devices": tried,
    }


# ---------------- 轻量语义打分 ----------------

def _tokens(text):
    text = (text or "").lower()
    words = set(re.findall(r"[a-z0-9_]{2,}", text))
    cjk = "".join(re.findall(r"[\u4e00-\u9fff]", text))
    chars = set(cjk)
    bigrams = {cjk[i:i + 2] for i in range(max(0, len(cjk) - 1))}
    return words | chars | bigrams


def lexical_scores(query, items):
    q = _tokens(query)
    out = []
    for it in items:
        toks = _tokens(it.get("text", ""))
        if q:
            inter = len(q & toks)
            denom = max(1, min(len(toks), 12))
            overlap = min(1.0, inter / denom)
        else:
            overlap = 0.0
        # 标题/关键词和题面有重合则略高，无信息时回退 0.5（先验归零附近）
        score = max(0.05, min(0.95, 0.42 + 0.42 * overlap))
        out.append({
            "id": str(it.get("id")),
            "score": round(score, 4),
            "rationale": f"词面语义回退（重合 {overlap:.2f}）",
        })
    return out


def _find_semantic_model(path):
    if not path:
        return None, None
    if os.path.isfile(path) and path.lower().endswith(".onnx"):
        return path, os.path.dirname(path)
    if os.path.isdir(path):
        for name in ("semantic.onnx", "model.onnx", "encoder_model.onnx", "semantic_model.onnx"):
            cand = os.path.join(path, name)
            if os.path.isfile(cand):
                return cand, path
        for f in sorted(os.listdir(path)):
            if f.lower().endswith(".onnx"):
                return os.path.join(path, f), path
    return None, None


def _mean_pool(last_hidden, attention_mask):
    # last_hidden: [batch, seq, hidden]; attention_mask: [batch, seq]
    if last_hidden.ndim == 2:
        return last_hidden
    if last_hidden.ndim == 3 and attention_mask is not None and attention_mask.shape[:2] == last_hidden.shape[:2]:
        mask = attention_mask[:, :, None].astype("float32")
        summed = (last_hidden * mask).sum(axis=1)
        counts = mask.sum(axis=1)
        return summed / (counts + 1e-9)
    return last_hidden.mean(axis=1)


def _normalize_rows(mat):
    import numpy as np
    norms = np.linalg.norm(mat, axis=1, keepdims=True)
    return mat / (norms + 1e-9)


def _encode_batch(tok, texts):
    """兼容 tokenizers <1.0 与 >=1.0：旧版用 enable_* + encode_batch，新版编译后用属性配置。"""
    if hasattr(tok, "enable_truncation"):
        tok.enable_truncation(max_length=256)
        tok.enable_padding()
        return tok.encode_batch(texts)
    from tokenizers import Padding, Truncation  # type: ignore
    tok.truncation = Truncation(max_length=256)
    tok.padding = Padding()
    return tok.compile().encode_batch(texts)


def onnx_semantic_scores(query, items, model_path, device):
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer  # type: ignore

    onnx_path, base = _find_semantic_model(model_path)
    if not onnx_path:
        raise RuntimeError(f"语义模型不存在（需要 .onnx 文件或目录含 .onnx）: {model_path}")
    tok_path = os.path.join(base, "tokenizer.json")
    if not os.path.isfile(tok_path):
        raise RuntimeError(f"缺少 tokenizer.json: {tok_path}")
    providers = []
    avail = ort.get_available_providers()
    use_ep = "OpenVINOExecutionProvider" in avail
    if use_ep:
        try:
            providers.append(("OpenVINOExecutionProvider", {"device_type": (device or "NPU")}))
        except Exception:
            use_ep = False
    providers.append("CPUExecutionProvider")
    sess = ort.InferenceSession(onnx_path, providers=providers)
    try:
        tok = Tokenizer.from_file(tok_path)
        texts = [query] + [str(it.get("text", "")) for it in items]
        encs = _encode_batch(tok, texts)
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(f"tokenizer 加载/编码失败（tokenizers 版本兼容）: {e}") from e
    input_ids = np.array([e.ids for e in encs], dtype=np.int64)
    attn = np.array([e.attention_mask for e in encs], dtype=np.int64)
    feed = {}
    names = {i.name for i in sess.get_inputs()}
    if "input_ids" in names:
        feed["input_ids"] = input_ids
    if "attention_mask" in names:
        feed["attention_mask"] = attn
    if "token_type_ids" in names:
        feed["token_type_ids"] = np.zeros_like(input_ids)
    outputs = sess.run(None, feed)
    out0 = np.asarray(outputs[0], dtype=np.float32)
    qvec = _normalize_rows(_mean_pool(out0[:1], attn[:1]))[0]
    cvecs = _normalize_rows(_mean_pool(out0[1:], attn[1:]))
    cos = cvecs @ qvec
    out = []
    for it, c in zip(items, cos):
        score = 1.0 / (1.0 + math.exp(-float(c) * 4.0))
        out.append({
            "id": str(it.get("id")),
            "score": round(max(0.0, min(1.0, score)), 4),
            "rationale": f"语义模型 cos={float(c):.3f}",
        })
    return out, os.path.basename(onnx_path), ("OpenVINOExecutionProvider" if use_ep else "CPUExecutionProvider")


def cmd_semantic_score(req):
    t0 = time.time()
    query = str(req.get("query") or "")
    items = req.get("items") or []
    if not isinstance(items, list):
        items = []
    items = [it for it in items if isinstance(it, dict)][:32]
    model_path = str(req.get("semantic_model_path") or req.get("model_path") or "").strip()
    device_req = str(req.get("device") or "auto")
    fallback_reason = None
    if model_path:
        try:
            devices = []
            try:
                import openvino as ov  # type: ignore
                devices = [str(d) for d in ov.Core().available_devices]
            except Exception:
                pass
            device, _fb, _reason = pick_device(device_req, devices)
            scores, model_name, provider = onnx_semantic_scores(query, items, model_path, device)
            return {
                "ok": True,
                "items": scores,
                "backend": "onnx-openvino" if provider == "OpenVINOExecutionProvider" else "onnx-cpu",
                "device": device,
                "model": model_name,
                "latency_ms": int((time.time() - t0) * 1000),
                "fallback": provider != "OpenVINOExecutionProvider",
                "fallback_reason": None if provider == "OpenVINOExecutionProvider" else "OpenVINOExecutionProvider 未启用，使用 CPU",
            }
        except Exception as e:  # noqa: BLE001
            fallback_reason = f"语义模型调用失败，回退词面先验: {e}"
    # 词面回退：确定性、可用、无需模型
    scores = lexical_scores(query, items)
    return {
        "ok": True,
        "items": scores,
        "backend": "lexical-fallback",
        "device": "cpu",
        "model": "lexical-v1",
        "latency_ms": int((time.time() - t0) * 1000),
        "fallback": True,
        "fallback_reason": fallback_reason,
    }


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    raw = sys.stdin.read() if not sys.stdin.isatty() else "{}"
    try:
        req = json.loads(raw) if raw.strip() else {}
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": f"请求不是合法 JSON: {e}"}, ensure_ascii=False))
        return 2
    if action == "probe":
        out = cmd_probe(req)
    elif action == "llm":
        out = cmd_llm(req)
    elif action == "semantic-score":
        out = cmd_semantic_score(req)
    else:
        out = {"ok": False, "error": f"未知子命令: {action}（可用 probe / llm / semantic-score）"}
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
