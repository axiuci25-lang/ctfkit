#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""upload_scan.py —— 任意文件上传扫描：上传带标记的 .php 探针并访问返回链接确认。"""
import os
import re
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from wc import *  # noqa: F401,F403

BOUNDARY = "----ctfkit2uploadboundary"
MARKER = "CTFKIT_UPLOAD_OK"


def multipart(field, filename, content, ctype="application/octet-stream"):
    body = (
        "--%s\r\n"
        'Content-Disposition: form-data; name="%s"; filename="%s"\r\n'
        "Content-Type: %s\r\n\r\n"
        "%s\r\n"
        "--%s--\r\n"
    ) % (BOUNDARY, field, filename, ctype, content, BOUNDARY)
    return body, {"Content-Type": "multipart/form-data; boundary=" + BOUNDARY}


def find_uploaded_url(resp_text, upload_url, filename, origin):
    for pat in (r'["\']([^"\']*uploads/[^"\']+)["\']', r'(/uploads/[A-Za-z0-9_.\-]+)'):
        m = re.search(pat, resp_text)
        if m:
            path = m.group(1)
            if path.startswith("http"):
                return path
            return urllib.parse.urljoin(upload_url, path)
    return urllib.parse.urljoin(origin + "/", "uploads/" + filename)


def upload(url, field, filename, content, headers, timeout):
    body, h = multipart(field, filename, content)
    hd = dict(headers)
    hd.update(h)
    status, text, _, _ = request(url, "POST", body, hd, timeout)
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(url))
    target = find_uploaded_url(text, url, filename, origin)
    return status, text, target, {"method": "POST", "url": url, "body": body, "headers": hd}


def main():
    ap = common_parser("任意文件上传扫描：上传探针文件并验证可访问")
    ap.add_argument("--filename", default="probe.php", help="上传文件名（默认 probe.php）")
    a = ap.parse_args()
    url = a.url
    param = a.param or "file"
    hd = headers_from(a)
    filename = a.filename
    content = '<?php echo "%s"; ?>' % MARKER
    steps = []
    status, text, up_url, up_step = upload(url, param, filename, content, hd, a.timeout)
    steps.append(up_step)
    evidence, ok = "", False
    if status != 0:
        gs, gtext, _, _ = request(up_url, "GET", None, hd, a.timeout)
        steps.append({"method": "GET", "url": up_url, "body": "", "headers": hd})
        if gs != 0 and (MARKER in gtext or MARKER in text):
            ok, evidence = True, "上传后访问 %s 命中标记 %s" % (up_url, MARKER)
    obj = make_result("upload", url, param, filename, evidence or ("上传响应未返回可访问标记（status=%s）" % status),
                      flag="", ok=ok, steps=steps, uploaded_url=up_url)
    write_result(a, obj)
    return 0


if __name__ == "__main__":
    sys.exit(main())
