#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""_dicts.py — CTFkit 内置字典加载器（v1.9.1，内部模块，不登记为工具）。

字典文件放在 scripts/dicts/ 下（UTF-8，一行一个词）：
  passwords.txt  内置弱口令字典（供 hash_id / hash_crack 默认校验）
  dirs.txt       内置目录/路径字典（供 dir_scan / dir_bust 默认探测）

读取规则：忽略空行与 # 注释行；去掉首尾空白；保序去重；文件缺失时返回空列表（由调用方决定回退或报错）。
"""
import os

DICT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dicts")
PASSWORDS_FILE = os.path.join(DICT_DIR, "passwords.txt")
DIRS_FILE = os.path.join(DICT_DIR, "dirs.txt")


def read_words(path):
    """读取词表文件：去空行/#注释、strip、保序去重；坏/缺失文件返回 []。"""
    out, seen = [], set()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                w = line.strip()
                if not w or w.startswith("#") or w in seen:
                    continue
                seen.add(w)
                out.append(w)
    except OSError:
        return []
    return out


def load_passwords():
    """内置弱口令候选（按常见度排序）。"""
    return read_words(PASSWORDS_FILE)


def load_dirs():
    """内置目录/路径候选（按常见度排序）。"""
    return read_words(DIRS_FILE)


def source_label(source):
    """把 dict_source 值转成中文说明，供日志输出。"""
    return {"builtin": "内置字典", "custom": "自定义词表", "none": "无"}.get(source, source or "无")