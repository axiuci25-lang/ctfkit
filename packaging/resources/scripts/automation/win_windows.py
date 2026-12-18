#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""win_windows.py — 枚举桌面顶层窗口（CTFkit · automation 方向 · 桌面 RPA）

用 ctypes 调 user32.EnumWindows 列出当前桌面的可见顶层窗口（标题 / PID / 窗口矩形），
可按标题关键字 --filter 过滤。做桌面自动化前先看看「窗口叫什么、在哪」。
仅 Windows；只用标准库。

用法示例：
    python scripts/automation/win_windows.py --filter CTF
"""
import argparse
import ctypes
import json
import os
import sys


def _api():
    from ctypes import wintypes as wt
    u = ctypes.WinDLL("user32", use_last_error=True)

    class RECT(ctypes.Structure):
        _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long), ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

    proto = ctypes.WINFUNCTYPE(ctypes.c_bool, wt.HWND, wt.LPARAM)
    u.EnumWindows.argtypes = [proto, wt.LPARAM]
    u.EnumWindows.restype = ctypes.c_bool
    u.GetWindowTextLengthW.argtypes = [wt.HWND]
    u.GetWindowTextLengthW.restype = ctypes.c_int
    u.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
    u.GetWindowTextW.restype = ctypes.c_int
    u.IsWindowVisible.argtypes = [wt.HWND]
    u.IsWindowVisible.restype = ctypes.c_bool
    u.GetWindowRect.argtypes = [wt.HWND, ctypes.POINTER(RECT)]
    u.GetWindowRect.restype = ctypes.c_bool
    u.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
    u.GetWindowThreadProcessId.restype = wt.DWORD
    return u, wt, RECT, proto


def enum_windows(visible_only=True, with_title=True):
    u, wt, RECT, proto = _api()
    out = []

    def cb(hwnd, lparam):
        vis = bool(u.IsWindowVisible(hwnd))
        if visible_only and not vis:
            return True
        n = u.GetWindowTextLengthW(hwnd)
        if n <= 0:
            if with_title:
                return True
            title = ""
        else:
            buf = ctypes.create_unicode_buffer(n + 1)
            u.GetWindowTextW(hwnd, buf, n + 1)
            title = buf.value
            if with_title and not title.strip():
                return True
        pid = wt.DWORD(0)
        u.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        r = RECT()
        u.GetWindowRect(hwnd, ctypes.byref(r))
        out.append({"hwnd": int(hwnd), "title": title, "pid": int(pid.value), "visible": vis,
                    "rect": [int(r.left), int(r.top), int(r.right), int(r.bottom)]})
        return True

    u.EnumWindows(proto(cb), 0)
    return out


def main():
    ap = argparse.ArgumentParser(description="枚举桌面顶层窗口（标题/PID/矩形），可按标题关键字过滤；仅 Windows",
                                 epilog="示例: win_windows.py --filter CTF")
    ap.add_argument("--filter", default="", help="只保留标题包含该关键字的窗口（忽略大小写）")
    ap.add_argument("--all", action="store_true", help="包含不可见窗口")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if os.name != "nt":
        msg = "仅支持 Windows 桌面"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    wins = enum_windows(visible_only=not a.all)
    if a.filter.strip():
        kw = a.filter.strip().lower()
        wins = [w for w in wins if kw in w["title"].lower()]
    wins.sort(key=lambda w: (w["rect"][1], w["rect"][0]))
    log = ["0x%X  pid=%-6d %4d,%4d %4dx%-4d  %s" % (w["hwnd"], w["pid"], w["rect"][0], w["rect"][1],
                                                     w["rect"][2] - w["rect"][0], w["rect"][3] - w["rect"][1], w["title"]) for w in wins]
    log.append("[窗口] 共 %d 个" % len(wins))
    payload = {"ok": True, "count": len(wins), "windows": wins}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())