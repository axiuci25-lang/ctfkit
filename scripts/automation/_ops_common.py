#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""_ops_common.py — automation 运维/自愈脚本的公共小工具（v1.10.0，内部模块，不登记为工具）。"""
import hashlib
import json
import os


def human_size(n):
    n = float(max(0, int(n)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "%.1f TB" % n


def iter_files(root):
    """递归列出 root 下所有普通文件（不跟随符号链接），返回排序后的绝对路径列表。"""
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            if os.path.isfile(p) and not os.path.islink(p):
                out.append(p)
    return out


def sha256_file(path, chunk=65536):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def json_print(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=1))


def fail(msg, code=2):
    """统一错误出口（文本模式打到 stdout，JSON 由调用方自行输出）。"""
    return code, msg