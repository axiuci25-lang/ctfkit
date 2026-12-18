#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""win_wait_window.py — 等待窗口出现 / 检查存在 / 激活窗口（CTFkit · automation 方向 · 桌面 RPA）

桌面自动化的「同步点」：等某个窗口出现再往下点、或把目标窗口拉到前台。
按标题子串（忽略大小写）匹配当前桌面顶层窗口。仅 Windows；只用标准库。

动作：
  exists  立刻检查，找到 exit 0，找不到 exit 1
  wait    轮询直到出现或超时（--timeout 秒）
  focus   找到后 ShowWindow + SetForegroundWindow 拉到前台

用法示例：
    python scripts/automation/win_wait_window.py --title CTFkit --action exists
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


def find_windows(title_part):
    from win_windows import enum_windows
    kw = title_part.strip().lower()
    return [w for w in enum_windows(visible_only=True) if kw in w["title"].lower()]


def main():
    ap = argparse.ArgumentParser(description="等待/检查/激活标题包含指定关键字的窗口（仅 Windows）",
                                 epilog="示例: win_wait_window.py --title CTFkit --action wait --timeout 30")
    ap.add_argument("--title", required=True, help="窗口标题关键字（子串，忽略大小写）")
    ap.add_argument("--action", choices=["exists", "wait", "focus"], default="wait")
    ap.add_argument("--timeout", type=float, default=10, help="wait 的最长等待秒数（默认 10）")
    ap.add_argument("--interval", type=float, default=0.3, help="wait 的轮询间隔秒（默认 0.3）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if os.name != "nt":
        msg = "仅支持 Windows 桌面"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2

    t0 = time.time()
    matched = []
    if a.action == "exists":
        matched = find_windows(a.title)
        ok = bool(matched)
        log = ("[存在] 找到 %d 个匹配窗口" % len(matched)) if ok else "[存在] 没找到匹配窗口"
    elif a.action == "focus":
        matched = find_windows(a.title)
        ok = bool(matched)
        if ok:
            import ctypes
            u = ctypes.WinDLL("user32", use_last_error=True)
            hwnd = matched[0]["hwnd"]
            u.ShowWindow(hwnd, 9)
            ok = bool(u.SetForegroundWindow(hwnd))
            log = "[聚焦] %s (0x%X) → %s" % (matched[0]["title"], hwnd, "成功" if ok else "SetForegroundWindow 未生效")
        else:
            log = "[聚焦] 没找到匹配窗口"
    else:
        deadline = time.time() + max(0.0, a.timeout)
        while True:
            matched = find_windows(a.title)
            if matched or time.time() >= deadline:
                break
            time.sleep(max(0.05, a.interval))
        ok = bool(matched)
        log = ("[等待] %.2fs 后出现：%s" % (time.time() - t0, matched[0]["title"])) if ok else ("[等待] %.1fs 超时，仍未出现" % a.timeout)
    waited = round(time.time() - t0, 3)
    payload = {"ok": ok, "action": a.action, "title": a.title, "waited_s": waited,
               "timed_out": (a.action == "wait" and not ok), "matched": matched}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else log)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())