#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mob_cert_scan.py — APK 签名证书速查：META-INF 签名块指纹 + CN 提取 + debug 证书识别（CTFkit · Mobile 原创 · 第 22 轮）

APK v1 签名在 META-INF/*.RSA|*.DSA|*.EC（PKCS#7/DER，里面含 X.509 证书）；CTF 题常考「这包是谁签的 / 是不是 debug 证书 / 证书里有没有 flag」。
本工具不需要 openssl：对签名块（或直接给的 DER/PEM 证书）算 SHA-256 指纹，用 DER 里 commonName OID（06 03 55 04 03）定位 CN 字符串，
并识别 "Android Debug" 调试证书特征；同时扫 flag 形态。

用法示例：
    python scripts/mobile/mob_cert_scan.py --file app.apk
    python scripts/mobile/mob_cert_scan.py --file cert.der --json
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import zipfile

OID_CN = bytes.fromhex("0603550403")
FLAG_RE = re.compile(rb"(?:flag|ctf|key)[A-Za-z0-9_]*\{[^}\r\n]{1,120}\}", re.I)


def der_cns(blob: bytes):
    """在 DER 里找 OID 2.5.4.3，后跟的 TLV 若是字符串类型就取出内容。"""
    out = []
    p = 0
    while True:
        i = blob.find(OID_CN, p)
        if i < 0:
            break
        p = i + len(OID_CN)
        if p + 2 > len(blob):
            break
        tag = blob[p]; ln = blob[p + 1]
        hdr = 2
        if ln & 0x80:
            n = ln & 0x7F
            if n == 0 or n > 2 or p + 2 + n > len(blob):
                continue
            ln = int.from_bytes(blob[p + 2:p + 2 + n], "big"); hdr = 2 + n
        if tag not in (0x0C, 0x13, 0x14, 0x16, 0x1E):
            continue
        raw = blob[p + hdr:p + hdr + ln]
        try:
            s = raw.decode("utf-16-be") if tag == 0x1E else raw.decode("utf-8" if tag == 0x0C else "latin-1")
        except Exception:
            continue
        if s and s not in out:
            out.append(s)
    return out


def load_pem_or_der(raw: bytes):
    if b"-----BEGIN" in raw:
        lines = [l for l in raw.decode("latin-1").splitlines() if l and not l.startswith("-----")]
        try:
            return base64.b64decode("".join(lines))
        except Exception:
            return raw
    return raw


def cert_info(name: str, blob: bytes):
    cns = der_cns(blob)
    text = blob.decode("latin-1", "replace")
    debug = "Android Debug" in text or any("Android Debug" in c for c in cns)
    flags = sorted({m.decode("latin-1") for m in FLAG_RE.findall(blob)})
    return {"file": name, "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest(), "subject_cn": cns,
            "debug_cert": debug, "flag_hints": flags}


def main():
    ap = argparse.ArgumentParser(description="APK 签名证书速查：META-INF 签名块 SHA-256 + CN 提取 + debug 证书识别",
                                 epilog="示例: mob_cert_scan.py --file app.apk --json")
    ap.add_argument("--file", required=True, help="APK（zip）或 DER/PEM 证书文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    certs = []
    try:
        if zipfile.is_zipfile(a.file):
            with zipfile.ZipFile(a.file) as z:
                for n in z.namelist():
                    low = n.lower()
                    if low.startswith("meta-inf/") and low.endswith((".rsa", ".dsa", ".ec")):
                        certs.append(cert_info(n, z.read(n)))
            if not certs:
                return fail("APK 里没有 META-INF/*.RSA|DSA|EC 签名块（可能是 v2+ 仅 APK Signing Block 签名）")
        else:
            with open(a.file, "rb") as f:
                certs.append(cert_info(os.path.basename(a.file), load_pem_or_der(f.read())))
    except Exception as e:
        return fail("读取失败: %s" % e)
    log = ["[签名证书] 找到 %d 个签名块" % len(certs)]
    for c in certs:
        log.append("  %s sha256=%s" % (c["file"], c["sha256"]))
        log.append("    CN: %s%s" % (", ".join(c["subject_cn"]) or "(未提取到)", "  ⚠ Android Debug 调试证书！" if c["debug_cert"] else ""))
        if c["flag_hints"]:
            log.append("    [!] flag 特征: %s" % ", ".join(c["flag_hints"]))
    payload = {"ok": True, "count": len(certs), "certs": certs}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())