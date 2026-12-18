# -*- coding: utf-8 -*-
"""traversal_scan.py —— 路径穿越 / 任意文件读取（小白版：只填一个 URL）

在参数里塞 ../ 一层层退到根，看能不能读到系统文件。
读到 root:x 或者 [fonts] 就算确认；读到 base64 一长串算疑似。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from vuln_common import *   # noqa: F401,F403


def scan(args):
    p = mk_probe(args)
    if not args.quiet:
        info(param_line(p))
        info("目标系统: %s" % args.os)
    rows = []
    for param in p.params:
        base = p.baseline(param)
        if base.status == 0:
            bad("参数 %s 请求失败，跳过" % param)
            continue
        hit = False
        for name, pl in TRAV_PAYLOADS:
            if args.os == "linux" and "win.ini" in pl:
                continue
            if args.os == "windows" and ("etc/passwd" in pl or "php://" in pl):
                continue
            if "php://" in pl and not args.wrapper:
                continue
            r = p.send(param, pl)
            if r.status == 0:
                continue
            mark, got = find_mark(r.text, TRAV_MARKS)
            if mark:
                rows.append(verdict("high", "traversal", "任意文件读取（%s）" % mark,
                                    param, pl, got))
                ok("%s：%s 命中 %s" % (param, name, mark))
                hit = True
                break
            body = r.text.strip()
            if len(body) > 40 and re.match(r"^[A-Za-z0-9+/=\s]+$", body) and "=" in body[-4:]:
                rows.append(verdict("mid", "traversal", "疑似文件读取（回显是 base64）",
                                    param, pl, body[:48]))
                hit = True
                break
        if not hit:
            warn("%s：没读到系统文件" % param)
    return rows


def main():
    ap = base_parser("路径穿越扫描：只填 --url，自动试 ../ 变体")
    ap.add_argument("--os", default="auto", choices=["auto", "linux", "windows"],
                    help="目标系统；不确定就用 auto")
    ap.add_argument("--wrapper", action="store_true",
                    help="额外试 php://filter 伪协议（PHP 站点再加）")
    a = ap.parse_args()
    return done(scan(a), a, "路径穿越结论")


if __name__ == "__main__":
    sys.exit(main())
