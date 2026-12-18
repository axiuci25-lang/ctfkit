#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""php_serialize_kit.py — PHP 序列化字符串解析 / 构造 / 长度自动修正（CTFkit 原创 · web 扩展 · 第 12 轮）

PHP 反序列化题常用：
  parse  把 PHP serialize 字符串解析成 JSON 结构（a 数组 / O 对象带 __class__ / s:i:d:b:N）
  build  把 JSON 文本构造成 PHP serialize（自动算 s:长度 / a:个数）
  patch  替换字符串值并**自动修正 s:长度**（s:5:"admin" → s:13:"administrator"），方便构造长度敏感 payload

用法示例：
    python scripts/web/21_extra/php_serialize_kit.py --action parse --text 'a:1:{s:4:"user";s:5:"admin";}'
    python scripts/web/21_extra/php_serialize_kit.py --action patch --text 'a:1:{s:4:"user";s:5:"admin";}' --find admin --replace administrator
"""
import argparse
import json
import re
import sys


class PhpParser:
    def __init__(self, s):
        self.s, self.i = s, 0

    def peek(self):
        return self.s[self.i:self.i + 1]

    def eat(self, expect):
        if not self.s.startswith(expect, self.i):
            raise ValueError("位置 %d 处应为 %r，实际是 %r" % (self.i, expect, self.s[self.i:self.i + 8]))
        self.i += len(expect)

    def until(self, ch):
        j = self.s.index(ch, self.i)
        out = self.s[self.i:j]
        self.i = j
        return out

    def value(self):
        t = self.peek()
        if t == "N":
            self.eat("N;"); return None
        if t == "b":
            self.eat("b:"); v = self.until(";") == "1"; self.eat(";"); return v
        if t == "i":
            self.eat("i:"); v = int(self.until(";")); self.eat(";"); return v
        if t == "d":
            self.eat("d:"); v = float(self.until(";")); self.eat(";"); return v
        if t == "s":
            self.eat("s:"); n = int(self.until(":")); self.eat(':"')
            raw = self.s[self.i:self.i + n]; self.i += n; self.eat('";')
            return raw
        if t == "a":
            self.eat("a:"); n = int(self.until(":")); self.eat(":{"); out = {}
            for idx in range(n):
                k = self.value(); v = self.value()
                out[str(k)] = v
            self.eat("}"); return out
        if t == "O":
            self.eat("O:"); ln = int(self.until(":")); self.eat(':"')
            cls = self.s[self.i:self.i + ln]; self.i += ln
            self.eat('":'); n = int(self.until(":")); self.eat(":{"); out = {"__class__": cls}
            for _ in range(n):
                k = self.value(); v = self.value()
                out[str(k)] = v
            self.eat("}"); return out
        raise ValueError("不支持的 PHP 序列化类型 %r（位置 %d）" % (t, self.i))


def php_build(v):
    if v is None:
        return "N;"
    if isinstance(v, bool):
        return "b:%d;" % (1 if v else 0)
    if isinstance(v, int):
        return "i:%d;" % v
    if isinstance(v, float):
        return "d:%s;" % repr(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return 's:%d:"%s";' % (len(b), v)
    if isinstance(v, list):
        parts = "".join(php_build(i) + php_build(x) for i, x in enumerate(v))
        return "a:%d:{%s}" % (len(v), parts)
    if isinstance(v, dict):
        if "__class__" in v and len(v) >= 1:
            cls = str(v["__class__"])
            props = {k: x for k, x in v.items() if k != "__class__"}
            inner = "".join(php_build(str(k)) + php_build(x) for k, x in props.items())
            return 'O:%d:"%s":%d:{%s}' % (len(cls.encode("utf-8")), cls, len(props), inner)
        inner = "".join(php_build(str(k)) + php_build(x) for k, x in v.items())
        return "a:%d:{%s}" % (len(v), inner)
    raise TypeError("无法序列化: %r" % type(v))


def main():
    ap = argparse.ArgumentParser(description="PHP 序列化工具：parse 解析成 JSON / build JSON→PHP serialize / patch 替换字符串并自动修正 s:长度",
                                 epilog="示例: php_serialize_kit.py --action patch --text 'a:1:{s:4:\"user\";s:5:\"admin\";}' --find admin --replace administrator")
    ap.add_argument("--action", choices=["parse", "build", "patch"], default="parse")
    ap.add_argument("--text", default="", help="PHP 序列化串（parse/patch）或 JSON 文本（build）")
    ap.add_argument("--file", default="", help="从文件读 --text 内容（可选）")
    ap.add_argument("--find", default="", help="patch：要替换的字符串值")
    ap.add_argument("--replace", default="", help="patch：替换成什么")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    text = a.text
    if a.file:
        try:
            with open(a.file, encoding="utf-8", errors="replace") as f:
                text = text or f.read()
        except OSError as e:
            print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件")
            return 2
    if not text.strip():
        msg = "给 --text 或 --file"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    try:
        if a.action == "parse":
            val = PhpParser(text.strip()).value()
            out = {"ok": True, "value": val}
            print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else json.dumps(val, ensure_ascii=False))
        elif a.action == "build":
            val = json.loads(text)
            php = php_build(val)
            out = {"ok": True, "serialized": php}
            print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else php)
        else:
            if not a.find:
                raise ValueError("patch 需要 --find")
            new_val = a.replace or ""
            new_len = len(new_val.encode("utf-8"))
            pat = re.compile(r's:(\d+):"(.*?)";', re.S)
            count = 0

            def repl(m):
                nonlocal count
                if m.group(2) == a.find:
                    count += 1
                    return 's:%d:"%s";' % (new_len, new_val)
                return m.group(0)

            patched = pat.sub(repl, text.strip())
            out = {"ok": True, "replacements": count, "serialized": patched}
            print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else patched)
    except Exception as e:
        msg = "%s: %s" % (type(e).__name__, e)
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())