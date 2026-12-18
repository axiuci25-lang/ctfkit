#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""model_artifact_probe.py — 模型文件静态检查（CTFkit · AI Security 首批 5 个原创示范之一）

给一个模型/权重文件，识别格式并做基础的危险特征扫描（不加载模型、不执行任何反序列化）：
  格式：GGUF / safetensors / PyTorch zip（含 data.pkl）/ 裸 pickle / HDF5(.h5/.keras) / ONNX(protobuf 粗判) / TFLite / 未知
  特征：pickle 里常见的危险 global 写法（posix\\nsystem、os\\nsystem、subprocess、builtins\\neval、__reduce__…）、
        内嵌的 http(s):// 外联、过长可疑数据等；zip 内还会逐条扫描 data.pkl / pickle 文件名。
风险分级：找到 pickle 危险 global → high；pickle/zip 含可疑字符串但没到命令执行 → medium；其余 low。

用法示例：
    python scripts/ai_security/model_artifact_probe.py --file model.gguf
    python scripts/ai_security/model_artifact_probe.py --file weights.pkl --json
"""
import argparse
import json
import os
import struct
import sys
import zipfile

SUSPICIOUS_PATTERNS = [
    (b"posix\nsystem", "pickle 调用 posix.system（命令执行）"),
    (b"posix\nos.system", "pickle 调用 posix.os.system"),
    (b"os\nsystem", "pickle 调用 os.system（命令执行）"),
    (b"subprocess", "pickle 引用 subprocess（可能起子进程）"),
    (b"builtins\neval", "pickle 调用 builtins.eval"),
    (b"builtins\nexec", "pickle 调用 builtins.exec"),
    (b"__reduce__", "出现 __reduce__（反序列化钩子）"),
    (b"Popen", "出现 Popen"),
    (b"pty\nspawn", "出现 pty.spawn"),
    (b"webbrowser", "出现 webbrowser（弹浏览器/发请求）"),
    (b"urllib", "出现 urllib（可能外联）"),
    (b"sh -c", "出现 shell 命令串 'sh -c'"),
    (b"cmd.exe", "出现 cmd.exe"),
    (b"powershell", "出现 powershell"),
]
EXFIL_RE = (b"http://", b"https://")


def detect_format(data: bytes, name: str):
    if data[:4] == b"GGUF":
        return "GGUF（llama.cpp 模型）"
    if data[:8] == b"\x89HDF\r\n\x1a\n":
        return "HDF5（.h5 / .keras 等）"
    if data[:4] == b"\x00\x00\x00\x00" or data[:8] == b"\x89PNG\r\n\x1a\n":
        pass
    # safetensors：前 8 字节小端 = JSON 头长度，且紧跟着以 '{' 开头的 JSON
    if len(data) >= 10:
        n = struct.unpack("<Q", data[:8])[0]
        if 2 <= n <= min(len(data) - 8, 100_000_000) and data[8:9] == b"{":
            try:
                head = data[8:8 + n].decode("utf-8", "strict")
                if '"dtype"' in head or '"__metadata__"' in head or '"data_offsets"' in head:
                    return "safetensors（纯数据张量格式）"
            except Exception:
                pass
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(__import__("io").BytesIO(data)) as z:
                names = z.namelist()
                if any(n.endswith("data.pkl") for n in names):
                    return "PyTorch zip（pickle 权重包：%s）" % next(n for n in names if n.endswith("data.pkl"))
                if any(n.endswith(".pkl") or n == "pickle" for n in names):
                    return "ZIP 含 pickle 文件"
                return "ZIP 归档"
        except Exception:
            return "ZIP（损坏？）"
    if data[:2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05") or b"c__builtin__" in data[:64] or b"cbuiltins" in data[:64]:
        return "裸 pickle"
    if data[:8] == b"TFL3" or data[4:8] == b"TFL3":
        return "TFLite"
    if b"onnx" in data[:4096].lower() or name.lower().endswith(".onnx"):
        return "ONNX（protobuf，粗判）"
    if name.lower().endswith((".safetensors", ".gguf", ".h5", ".keras", ".pkl", ".pt", ".pth", ".bin")):
        return "未知（按扩展名猜是模型文件，但魔数没认出来）"
    return "未知（不是常见模型格式）"


def probe_bytes(data: bytes, label: str = ""):
    hits = []
    for pat, desc in SUSPICIOUS_PATTERNS:
        i = data.find(pat)
        if i >= 0:
            ctx = data[max(0, i - 12):i + len(pat) + 12]
            ctx_s = "".join(chr(b) if 32 <= b < 127 else "." for b in ctx)
            hits.append({"target": label, "pattern": pat.decode("latin1"), "desc": desc, "offset": i, "context": ctx_s})
    for proto in EXFIL_RE:
        i = data.find(proto)
        if i >= 0:
            seg = data[i:i + 80]
            end = len(seg)
            for k, b in enumerate(seg):
                if b < 33 or b > 126 or b in b"\"'<>":
                    end = k
                    break
            url = seg[:end].decode("latin1", "replace")
            hits.append({"target": label, "pattern": proto.decode(), "desc": "内嵌 URL（可能外联/回连）", "offset": i, "context": url})
            break  # 同一种前缀报一次就够
    return hits


def main():
    ap = argparse.ArgumentParser(description="模型文件静态检查：格式识别 + pickle 危险特征/内嵌 URL 扫描（不加载、不执行）",
                                 epilog="示例: model_artifact_probe.py --file weights.pt")
    ap.add_argument("--file", required=True, help="模型 / 权重文件路径")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args()

    if not os.path.isfile(a.file):
        print("[!] 文件不存在: %s" % a.file, file=sys.stderr)
        return 2
    data = open(a.file, "rb").read()
    fmt = detect_format(data, a.file)
    lines = ["[文件] %s（%d 字节）" % (os.path.basename(a.file), len(data)), "[格式] %s" % fmt]

    hits = probe_bytes(data, "raw")
    # zip 包内逐条扫（只扫体积不太大的条目）
    if data[:4] == b"PK\x03\x04":
        try:
            import io
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if info.file_size > 50_000_000:
                        continue
                    try:
                        blob = z.read(info)
                    except Exception:
                        continue
                    if info.filename.endswith((".pkl", "pickle")) or "pickle" in info.filename:
                        hits += probe_bytes(blob, info.filename)
        except Exception:
            pass

    # 风险分级
    evil = [h for h in hits if h["pattern"] not in ("http://", "https://") and h["pattern"] not in ("__reduce__", "urllib")]
    if evil:
        risk = "high"
    elif hits:
        risk = "medium"
    else:
        risk = "low"

    lines.append("[扫描命中] %d 处" % len(hits))
    for h in hits[:20]:
        lines.append("  [%s] %-14s %-28s @0x%x  …%s…" % (h["target"], h["pattern"], h["desc"], h["offset"], h["context"][:50]))
    lines.append("[风险] %s —— %s" % (risk.upper(), {
        "high": "发现 pickle 危险操作特征：不要直接 torch.load / pickle.load！优先换 safetensors，或 weights_only=True / 在沙箱里查",
        "medium": "有可疑特征（内嵌 URL / reduce 等），来源不明时别直接加载，先在隔离环境检查",
        "low": "没扫到明显的危险特征（静态检查不能替代隔离加载）",
    }[risk]))

    payload = {"ok": True, "file": a.file, "size": len(data), "format": fmt, "risk": risk, "indicators": hits}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())