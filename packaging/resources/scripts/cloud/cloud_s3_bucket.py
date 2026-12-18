#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cloud_s3_bucket.py — S3 桶 URL 解析与对象地址生成：bucket / region / key → 虚拟主机·路径风格端点 + 敏感文件候选（CTFkit · Cloud 原创 · 第 23 轮）

支持三种输入（互斥）：
  --bucket my-bucket            （可加 --region ap-northeast-1 与 --key path）
  --url s3://my-bucket/dir/a.zip
  --url https://my-bucket.s3.eu-west-1.amazonaws.com/a/b   （虚拟主机风格）
  --url https://s3.amazonaws.com/my-bucket/a/b              （路径风格）
  --url http://my-bucket.s3-website-us-east-1.amazonaws.com （静态网站端点）
输出：bucket / region / key / endpoints（virtual_hosted, path_style, website, list_v2）+ candidate_files（对常见敏感文件名生成对象 URL：
.env / config.json / backup.zip / .git/config / db.sql / terraform.tfstate / flag.txt …；--wordlist 可追加自定义逗号分隔清单）。
桶名按 S3 规则校验（3–63 位小写字母数字 . -，不能有 .. 或 IP 形式）。

用法示例：
    python scripts/cloud/cloud_s3_bucket.py --url s3://ctf-bucket/backup.zip --json
"""
import argparse
import json
import re
import sys
from urllib.parse import urlparse

DEFAULT_WORDS = [".env", "config.json", "backup.zip", "backup.tar.gz", "www.zip", "site.zip", "web.config", ".git/config",
                 "db.sql", "dump.sql", "data.json", "credentials", ".aws/credentials", "secrets.json", "terraform.tfstate",
                 "private.key", "id_rsa", "Dockerfile", "docker-compose.yml", "logs/access.log", "index.html", "flag", "flag.txt"]
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
IPLIKE_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def validate_bucket(b: str):
    if not BUCKET_RE.match(b):
        return "桶名长度/字符不合法（需 3–63 位小写字母数字 . -，首尾为字母数字）"
    if ".." in b:
        return "桶名不能包含连续两个点"
    if IPLIKE_RE.match(b):
        return "桶名不能是 IP 地址形式"
    return ""


def parse_url(u: str):
    if u.startswith("s3://"):
        p = urlparse(u)
        return p.netloc, "", p.path.lstrip("/"), False
    p = urlparse(u)
    if p.scheme not in ("http", "https") or not p.netloc:
        return None
    host, path = p.netloc, p.path.lstrip("/")
    website = ".s3-website-" in host or ".s3-website." in host
    # 虚拟主机风格：<bucket>.s3[.][-.]<region>.amazonaws.com 或 <bucket>.s3.amazonaws.com
    m = re.match(r"^(.+?)\.s3(?:[.-]website[.-]|\.)([a-z0-9-]+)?\.?amazonaws\.com$", host)
    if m:
        return m.group(1), (m.group(2) or ""), path, website
    m = re.match(r"^(.+?)\.s3\.amazonaws\.com$", host)
    if m:
        return m.group(1), "", path, False
    # 路径风格：s3[.][region.]amazonaws.com/<bucket>/<key>
    m = re.match(r"^s3(?:[.-]([a-z0-9-]+))?\.amazonaws\.com$", host)
    if m and path:
        parts = path.split("/", 1)
        return parts[0], (m.group(1) or ""), (parts[1] if len(parts) > 1 else ""), False
    return None


def main():
    ap = argparse.ArgumentParser(description="S3 桶 URL 解析与对象地址生成：bucket/region/key → 端点 + 敏感文件候选",
                                 epilog="示例: cloud_s3_bucket.py --url s3://ctf-bucket/backup.zip --json")
    ap.add_argument("--bucket", default="", help="桶名")
    ap.add_argument("--region", default="", help="区域（如 us-east-1；可空）")
    ap.add_argument("--key", default="", help="对象 key（可空）")
    ap.add_argument("--url", default="", help="s3:// 或 http(s):// 桶 URL")
    ap.add_argument("--wordlist", default="", help="追加候选文件名（逗号分隔）")
    ap.add_argument("--no-candidates", action="store_true", help="不生成候选对象 URL")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    def fail(msg, code=2):
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return code

    if a.url:
        r = parse_url(a.url.strip())
        if r is None:
            return fail("无法解析该 URL（支持 s3://bucket/key、虚拟主机/路径风格/website 的 amazonaws.com 地址）")
        bucket, region, key, website = r
    elif a.bucket:
        bucket, region, key, website = a.bucket.strip(), a.region.strip(), a.key.strip().lstrip("/"), False
    else:
        return fail("需要 --bucket 或 --url")
    err = validate_bucket(bucket)
    if err:
        return fail("桶名不合法: %s（%s）" % (bucket, err))
    host_vh = "%s.s3.%s.amazonaws.com" % (bucket, region) if region else "%s.s3.amazonaws.com" % bucket
    host_path = "s3.%s.amazonaws.com" % region if region else "s3.amazonaws.com"
    host_web = ("%s.s3-website-%s.amazonaws.com" % (bucket, region)) if region else ("%s.s3-website.amazonaws.com" % bucket)
    endpoints = {"virtual_hosted": "https://" + host_vh, "path_style": "https://%s/%s" % (host_path, bucket),
                 "website": "http://" + host_web, "list_v2": "https://%s/?list-type=2" % host_vh,
                 "object_virtual_hosted": ("https://%s/%s" % (host_vh, key)) if key else None}
    candidates = []
    if not a.no_candidates:
        words = list(dict.fromkeys(DEFAULT_WORDS + [w.strip() for w in a.wordlist.split(",") if w.strip()]))
        candidates = [{"key": w, "url": "https://%s/%s" % (host_vh, w)} for w in words]
    findings = []
    if website:
        findings.append("这是 S3 静态网站端点（s3-website-*）：只服务静态内容，但若桶允许公开读，常能直接列目录/读对象")
    findings.append("候选文件是对常见泄露名做只读探测用的 URL 清单（对象 URL 可被直接 GET）；403 但存在即说明桶名被占用")
    log = ["[S3 桶] bucket=%s region=%s key=%s" % (bucket, region or "(未指定)", key or "-")]
    log.append("  虚拟主机: %s" % endpoints["virtual_hosted"])
    log.append("  路径风格: %s" % endpoints["path_style"])
    log.append("  ListObjectsV2: %s" % endpoints["list_v2"])
    if key:
        log.append("  对象地址: %s" % endpoints["object_virtual_hosted"])
    log.append("  候选敏感文件 %d 个（示例）: %s" % (len(candidates), ", ".join(c["key"] for c in candidates[:8])))
    out = {"ok": True, "bucket": bucket, "region": region or None, "key": key or None, "website_endpoint": website,
           "endpoints": endpoints, "candidate_files": candidates, "findings": findings}
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())