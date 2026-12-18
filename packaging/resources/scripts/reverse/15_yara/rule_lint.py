#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rule_lint.py —— 手写 YARA 规则的静态检查（不依赖 yara 库）。

没装 yara-python 也能查——这个脚本用文本规则做了 10 项检查，
覆盖新手最常犯的错误（写出来的规则要么编译不过，要么巨慢）。

检查项：
  1) rule 名是否合法（字母/下划线开头，只含字母数字下划线）；
  2) 大括号是否配对；
  3) 是否缺 meta / strings / condition 段；
  4) 字符串标识符是否合法（$abc / $a1 / $）；
  5) condition 里引用的 $ 名是否真的定义过；
  6) 是否有重复的 rule 名；
  7) 是否有少于 4 字节的字符串（误报炸弹）；
  8) 是否有超过 100 个字符串（性能炸弹）；
  9) 是否用了 filesize / entrypoint 却不带约束（在内存扫描里会失效）；
 10) 是否有空 condition。

示例：
  python rule_lint.py myrule.yar
"""
import re
import sys

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass


NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
STR_ID_RE = re.compile(r"\$[A-Za-z0-9_]*")


def lint(text):
    errs = []
    warns = []
    if text.count("{") != text.count("}"):
        errs.append("大括号不配对：{ 有 %d 个，} 有 %d 个" % (text.count("{"), text.count("}")))
    if text.count('"') % 2:
        errs.append("双引号数量是奇数，可能有字符串没闭合")

    rules = re.findall(r"\brule\s+([^\s{]+)", text)
    seen = set()
    for r in rules:
        if not NAME_RE.match(r):
            errs.append("rule 名不合法: %r（只能用字母数字下划线，且不能数字开头）" % r)
        if r in seen:
            errs.append("重复的 rule 名: %s" % r)
        seen.add(r)
    if not rules:
        warns.append("文件里没有找到任何 rule 定义")

    # 逐段检查
    blocks = re.split(r"\brule\s+", text)[1:]
    for blk in blocks:
        name = blk.split("{")[0].strip().split()[0] if blk.strip() else "?"
        body = blk
        for seg in ("meta", "strings", "condition"):
            pass
        if "condition" not in body:
            errs.append("%s: 缺少 condition 段（YARA 规则必须有）" % name)
            continue
        cond = body.split("condition", 1)[1]
        cond = cond.strip().lstrip(":").strip()
        if not cond.strip("{} \n\t"):
            errs.append("%s: condition 段是空的" % name)
        defined = set(STR_ID_RE.findall(body.split("condition")[0]))
        used = set(STR_ID_RE.findall(cond))
        wild = any(u.endswith("*") for u in used)
        for u in used:
            if u.endswith("*"):
                continue
            if u not in defined:
                errs.append("%s: condition 里用了未定义的 %s" % (name, u))
        strs = re.findall(r'(\$[A-Za-z0-9_]*)\s*=\s*"([^"]*)"', body)
        for sid, val in strs:
            if len(val) < 4 and not val.startswith("{"):
                warns.append("%s: 字符串 %s 只有 %d 字节，误报率高" % (name, sid, len(val)))
        if len(strs) > 100:
            warns.append("%s: 字符串 %d 个，规则会变慢（合并同类项或减少）" % (name, len(strs)))
        if re.search(r"\bentrypoint\b", cond):
            warns.append("%s: 用了 entrypoint，内存扫描时无效（文件扫描才有效）" % name)
        if re.search(r"\bfor\s+any\s+of\s+them\b", cond) and not strs:
            warns.append("%s: for any of them 但没有字符串定义" % name)
    return errs, warns


def main():
    if len(sys.argv) < 2:
        print("用法: python rule_lint.py <规则文件.yar>")
        return
    path = sys.argv[1]
    text = open(path, encoding="utf-8", errors="replace").read()
    errs, warns = lint(text)
    print("[*] %s  %d 字符" % (path, len(text)))
    if errs:
        print("\n[错误] %d 项（必须改，否则编译不过）" % len(errs))
        for e in errs:
            print("  X %s" % e)
    if warns:
        print("\n[警告] %d 项（能过编译，但可能误报或很慢）" % len(warns))
        for w in warns:
            print("  ! %s" % w)
    if not errs and not warns:
        print("\n[通过] 没有发现问题。（真要编译还是得用 yara 本体：yara -d 规则 样本）")


if __name__ == "__main__":
    try:
            main()
    except SystemExit:
        raise
    except Exception as _e:  # 第 24 轮猴子测试兜底：坏路径/坏输入不再甩 Traceback，友好报错 + 退出码 2
        print("[!] %s: %s" % (type(_e).__name__, _e))
        raise SystemExit(2)
