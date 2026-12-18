#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""batch_run.py —— 对目录里的每个文件批量执行一条命令模板。

场景：你手上有 100 个样本，想统一跑一遍 strings / pe_parse / hash_all，
     不想一个个敲，也不想一个失败就全中断。

命令模板里可用的占位符：
  {file}  文件的完整路径
  {name}  文件名（不含目录）
  {stem}  文件名（去扩展名）
  {dir}   文件所在目录

示例：
  python batch_run.py ./samples -c "python ../03_strings/strings_scan.py {file} -n 6" -j 4
  python batch_run.py ./samples -c "python ../02_peelf/pe_parse.py {file}" -o out.jsonl
"""
import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import sys as _sys
try:
    _sys.stdout.reconfigure(errors="replace")
except Exception:
    pass



def pick_files(root, exts, recursive):
    out = []
    if recursive:
        for d, _, fs in os.walk(root):
            for f in fs:
                out.append(os.path.join(d, f))
    else:
        for f in os.listdir(root):
            p = os.path.join(root, f)
            if os.path.isfile(p):
                out.append(p)
    if exts:
        want = tuple("." + e.lower().lstrip(".") for e in exts)
        out = [p for p in out if p.lower().endswith(want)]
    return sorted(out)


def run_one(cmd_tpl, path, timeout):
    name = os.path.basename(path)
    stem, _ = os.path.splitext(name)
    cmd = (cmd_tpl.replace("{file}", path)
                  .replace("{name}", name)
                  .replace("{stem}", stem)
                  .replace("{dir}", os.path.dirname(path) or "."))
    t0 = time.time()
    rec = {"file": path, "cmd": cmd, "rc": None, "ms": 0, "out": "", "err": ""}
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout)
        rec["rc"] = p.returncode
        rec["out"] = p.stdout.decode("utf-8", "replace")
        rec["err"] = p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        rec["rc"] = "timeout"
        rec["err"] = "超时 %ss" % timeout
    except Exception as e:
        rec["rc"] = "error"
        rec["err"] = str(e)
    rec["ms"] = int((time.time() - t0) * 1000)
    rec["ok"] = rec["rc"] == 0
    return rec


def main():
    ap = argparse.ArgumentParser(description="批量执行命令模板")
    ap.add_argument("root", help="样本目录")
    ap.add_argument("-c", "--cmd", required=True, help='命令模板，用 {file} 占位')
    ap.add_argument("-e", "--ext", nargs="*", default=[], help="只跑这些扩展名，如 exe dll")
    ap.add_argument("-r", "--recursive", action="store_true", help="递归子目录")
    ap.add_argument("-j", "--jobs", type=int, default=4, help="并发数(默认 4)")
    ap.add_argument("-t", "--timeout", type=int, default=60, help="单条超时秒(默认 60)")
    ap.add_argument("-o", "--out", default="batch_out.jsonl", help="结果 JSONL")
    ap.add_argument("--tail", type=int, default=400, help="每条保留的输出字符数(默认 400)")
    args = ap.parse_args()

    files = pick_files(args.root, args.ext, args.recursive)
    if not files:
        raise SystemExit("[!] 目录里没有符合条件的文件")
    print("[*] 待跑 %d 个文件，并发 %d，超时 %ds" % (len(files), args.jobs, args.timeout))

    ok = fail = 0
    t0 = time.time()
    with open(args.out, "w", encoding="utf-8") as w, \
         ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futs = {pool.submit(run_one, args.cmd, f, args.timeout): f for f in files}
        for i, fut in enumerate(as_completed(futs), 1):
            rec = fut.result()
            if rec["ok"]:
                ok += 1
            else:
                fail += 1
            rec["out"] = rec["out"][-args.tail:]
            rec["err"] = rec["err"][-args.tail:]
            w.write(json.dumps(rec, ensure_ascii=False) + "\n")
            w.flush()
            flag = "OK " if rec["ok"] else "FAIL"
            print("  [%3d/%3d] %s %-40s %5dms" % (i, len(files), flag,
                  os.path.basename(rec["file"])[:40], rec["ms"]))

    print("\n[*] 完成：成功 %d，失败 %d，耗时 %.1fs" % (ok, fail, time.time() - t0))
    print("[*] 结果 %s" % args.out)
    print("[*] 下一步：python batch_collect.py %s" % args.out)


if __name__ == "__main__":
    main()
