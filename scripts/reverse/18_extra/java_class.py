#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""java_class.py — Java .class 文件解析（CTFkit 原创 · reverse 扩展）

解析 Java 字节码 .class：magic CAFEBABE、次/主版本号（major 52=Java8、61=Java17…）、
常量池（Utf8/Class/NameAndType/Methodref 等）、this_class / super_class 名、接口列表、
字段与方法名+描述符（如 main([Ljava/lang/String;)V）、SourceFile 属性。

用法示例：
    python scripts/reverse/18_extra/java_class.py --file Hello.class
"""
import argparse
import json
import struct
import sys

MAJOR = {45: "Java 1.1", 46: "Java 1.2", 47: "Java 1.3", 48: "Java 1.4", 49: "Java 5", 50: "Java 6",
         51: "Java 7", 52: "Java 8", 53: "Java 9", 54: "Java 10", 55: "Java 11", 56: "Java 12", 57: "Java 13",
         58: "Java 14", 59: "Java 15", 60: "Java 16", 61: "Java 17", 62: "Java 18", 63: "Java 19", 64: "Java 20",
         65: "Java 21"}


class Reader:
    def __init__(self, b):
        self.b, self.i = b, 0

    def u1(self):
        v = self.b[self.i]; self.i += 1; return v

    def u2(self):
        v = struct.unpack_from(">H", self.b, self.i)[0]; self.i += 2; return v

    def u4(self):
        v = struct.unpack_from(">I", self.b, self.i)[0]; self.i += 4; return v

    def take(self, n):
        v = self.b[self.i:self.i + n]; self.i += n; return v


def parse(data):
    r = Reader(data)
    if data[:4] != b"\xca\xfe\xba\xbe":
        raise ValueError("不是 CAFEBABE 开头，不是 .class 文件")
    r.take(4)
    minor, major = r.u2(), r.u2()
    cp_count = r.u2()
    cp = {}
    i = 1
    while i < cp_count:
        tag = r.u1()
        if tag == 1:
            cp[i] = ("Utf8", r.take(r.u2()).decode("utf-8", "replace"))
        elif tag in (3, 4):
            cp[i] = ("Int/Float", r.u4())
        elif tag in (5, 6):
            cp[i] = ("Long/Double", r.u4())
            i += 1
        elif tag in (7, 8, 16, 19, 20):
            cp[i] = ("Ref1", r.u2())
        elif tag in (9, 10, 11, 12, 17, 18):
            cp[i] = ("Ref2", r.u2(), r.u2())
        elif tag == 15:
            cp[i] = ("MethodHandle", r.u1(), r.u2())
        else:
            raise ValueError("未知常量池 tag=%d @#%d" % (tag, i))
        i += 1

    def utf(idx):
        e = cp.get(idx)
        return e[1] if e and e[0] == "Utf8" else ""

    def cls(idx):
        e = cp.get(idx)
        if not e or e[0] != "Ref1":
            return ""
        if cp.get(e[1], ("", ""))[0] == "Utf8":
            return cp[e[1]][1]
        return ""

    access = r.u2()
    this_class = cls(r.u2())
    super_class = cls(r.u2())
    iface_count = r.u2()
    ifaces = [cls(r.u2()) for _ in range(iface_count)]

    def members():
        n = r.u2()
        out = []
        for _ in range(n):
            acc = r.u2()
            name, desc = utf(r.u2()), utf(r.u2())
            na = r.u2()
            for _ in range(na):
                r.u2(); ln = r.u4(); r.take(ln)
            out.append({"name": name, "desc": desc, "access": acc})
        return out

    fields = members()
    methods = members()
    attrs = []
    source_file = ""
    na = r.u2()
    for _ in range(na):
        an = utf(r.u2()); ln = r.u4(); blob = r.take(ln)
        attrs.append(an)
        if an == "SourceFile" and len(blob) >= 2:
            source_file = utf(struct.unpack(">H", blob[:2])[0])
    return {"major": major, "minor": minor, "major_name": MAJOR.get(major, "未知版本"),
            "cp_count": cp_count - 1, "this_class": this_class, "super_class": super_class,
            "interfaces": ifaces, "access": access, "fields": fields, "methods": methods,
            "attributes": attrs, "source_file": source_file}


def main():
    ap = argparse.ArgumentParser(description="解析 Java .class：版本、类名/父类、接口、字段、方法名+描述符、SourceFile",
                                 epilog="示例: java_class.py --file Hello.class")
    ap.add_argument("--file", required=True, help=".class 文件路径")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        data = open(a.file, "rb").read()
    except OSError as e:
        print(json.dumps({"ok": False, "error": "读不到文件: %s" % e}, ensure_ascii=False) if a.json else "[!] 读不到文件")
        return 2
    try:
        info = parse(data)
    except Exception as e:
        msg = "解析失败: %s" % e
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    out = {"ok": True, "file": a.file, **info}
    log = ["[class] %s  major=%d (%s)  minor=%d" % (info["this_class"], info["major"], info["major_name"], info["minor"]),
           "  extends %s  implements %s" % (info["super_class"] or "-", ", ".join(info["interfaces"]) or "-"),
           "  常量池 %d 项；字段 %d 个；方法 %d 个" % (info["cp_count"], len(info["fields"]), len(info["methods"]))]
    for m in info["methods"]:
        log.append("    %s%s" % (m["name"], m["desc"]))
    if info["source_file"]:
        log.append("  SourceFile: %s" % info["source_file"])
    print(json.dumps(out, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())