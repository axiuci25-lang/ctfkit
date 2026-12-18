#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""compile_check.py — 把 scripts/ 下所有 .py 编译一遍（只查语法，不执行）。

verify.py 的 smoke 档第一步：任何脚本语法坏了，后面按名字跑的单套测试都会以奇怪的方式失败，
先用 1~3 秒把 321 个脚本的语法全查一遍，失败信息更直接。
"""
import compileall
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    ok = compileall.compile_dir(os.path.join(ROOT, "scripts"), quiet=1, force=False, legacy=False)
    print("compileall: %s" % ("ok" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
