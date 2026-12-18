#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""eml_parse.py — 解析 .eml 邮件：头字段 / 正文 / 附件清单（并扫 flag 串）（CTFkit · 取证 forensics 原创 · 第 17 轮）

取证题给一封导出的邮件（.eml）：查发件人/收件人/主题/Date/Message-ID/伪造的 Received 链，
正文预览，附件列表（文件名/类型/大小）——并扫描邮件头部、正文与可读文本附件里的 flag{…}；
带附件且像文本的（txt/html/csv/json/code）会把内容预览出来；二进制附件提示可存盘后再用其它工具分析。

用法示例：
    python scripts/forensics/eml_parse.py --file mail.eml
    python scripts/forensics/eml_parse.py --file mail.eml --json
"""
import argparse
import email
import email.policy
import json
import os
import re
import sys

FLAG_RE = re.compile(r"(?:flag|ctf|nctf|nssctf|iscc)\{[^}\r\n]{1,200}\}", re.I)


def main():
    ap = argparse.ArgumentParser(description="解析 .eml 邮件：头字段/正文/附件清单 + flag 串扫描",
                                 epilog="示例: eml_parse.py --file mail.eml --json")
    ap.add_argument("--file", required=True, help=".eml 邮件文件")
    ap.add_argument("--max", type=int, default=10, help="正文/附件预览最多几段（默认 10）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=1):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if not os.path.isfile(a.file):
        return fail("文件不存在: %s" % a.file, 2)
    try:
        with open(a.file, "rb") as f:
            raw = f.read()
        msg = email.message_from_bytes(raw, policy=email.policy.default)
    except Exception as e:
        return fail("解析失败: %s" % e)
    headers = {}
    for k in ("From", "To", "Cc", "Subject", "Date", "Message-ID", "Reply-To", "Return-Path", "X-Mailer", "User-Agent"):
        try:
            v = msg.get(k)
        except Exception:
            v = None
        if v:
            headers[k] = str(v)[:200]
    received = [str(x)[:200] for x in (msg.get_all("Received") or [])][:6]
    bodies, attachments, flags = [], [], []
    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        try:
            ctype = part.get_content_type()
            disp = (part.get_content_disposition() or "")
            fname = part.get_filename()
        except Exception:
            continue
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
        if fname or disp == "attachment":
            texty = ctype.startswith("text/") or ctype in ("application/json", "application/javascript", "application/xml")
            preview = payload[:200].decode("utf-8", "replace") if texty else ""
            attachments.append({"filename": fname or "(未命名)", "content_type": ctype, "size": len(payload),
                                "text_preview": preview.replace("\n", " ")[:120]})
            scan = payload.decode("utf-8", "replace") if texty else ""
        elif ctype == "text/plain" and disp != "attachment":
            scan = payload.decode(part.get_content_charset() or "utf-8", "replace")
            bodies.append(scan[:1000])
        elif ctype == "text/html":
            scan = payload.decode(part.get_content_charset() or "utf-8", "replace")
            bodies.append(re.sub(r"<[^>]+>", " ", scan)[:1000])
        else:
            scan = ""
        for m in FLAG_RE.finditer(scan):
            flags.append(m.group(0))
    htxt = "\n".join(list(headers.values()) + received)
    for m in FLAG_RE.finditer(htxt):
        flags.append(m.group(0))
    log = ["[EML] %s | 头字段 %d | Received %d | 正文段 %d | 附件 %d | flag 命中 %d" % (
        os.path.basename(a.file), len(headers), len(received), len(bodies), len(attachments), len(set(flags)))]
    for k, v in headers.items():
        log.append("  %-12s %s" % (k + ":", v[:120]))
    for r in received[:4]:
        log.append("  [Received] %s" % r)
    for b in bodies[:a.max]:
        log.append("  [正文] %s" % b.replace("\n", " ")[:160])
    for at in attachments[:a.max]:
        log.append("  [附件] %-28s %-28s %6dB %s" % (at["filename"], at["content_type"], at["size"], at["text_preview"][:60]))
    for fl in sorted(set(flags))[:a.max]:
        log.append("  [flag] %s" % fl)
    payload = {"ok": True, "headers": headers, "received": received, "bodies": bodies[:a.max],
               "attachments": attachments[:a.max], "flags": sorted(set(flags))[:20]}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())