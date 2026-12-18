#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""win_click.py — 脚本化键鼠宏：按步骤列表移动/点击/打字/按键/滚轮（CTFkit · automation 方向 · 桌面 RPA）

用 ctypes 调 user32（SetCursorPos / mouse_event / keybd_event），零第三方依赖。步骤用 ; 或换行分隔：
  move x,y        鼠标移动到屏幕坐标 (x,y)
  click x,y       移动到 (x,y) 并左键单击
  wheel delta     滚轮（正数向上，负数向下）
  wait ms         等待毫秒
  type 文本       逐字符输入（ASCII 可见字符，走 VkKeyScanW）
  key 名字        enter / esc / tab / space / backspace / delete / up / down / left / right / home / end

先加 --dry-run 只校验语法、打印计划，确认无误再去掉 --dry-run 真跑。

用法示例：
    python scripts/automation/win_click.py --steps "click 600,400; wait 300; type hello; key enter" --dry-run
"""
import argparse
import json
import os
import sys
import time

KEYS = {
    "enter": 0x0D, "esc": 0x1B, "escape": 0x1B, "tab": 0x09, "space": 0x20, "backspace": 0x08,
    "delete": 0x2E, "del": 0x2E, "up": 0x26, "down": 0x28, "left": 0x25, "right": 0x27,
    "home": 0x24, "end": 0x23, "pageup": 0x21, "pagedown": 0x22, "f5": 0x74, "f11": 0x7A,
}
KEYEVENTF_KEYUP = 0x0002
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_WHEEL = 0x0800


def split_steps(text):
    out = []
    for raw in text.replace("；", ";").splitlines():
        for part in raw.split(";"):
            p = part.strip()
            if p:
                out.append(p)
    return out


def parse_xy(s):
    parts = s.replace("，", ",").split(",")
    if len(parts) != 2:
        raise ValueError("需要 x,y 两个整数")
    return int(parts[0].strip()), int(parts[1].strip())


def parse_steps(steps):
    plan, errors = [], []
    for i, st in enumerate(steps, 1):
        try:
            head, _, rest = st.partition(" ")
            act = head.lower()
            rest = rest.strip()
            if act == "move":
                x, y = parse_xy(rest)
                plan.append({"i": i, "act": "move", "x": x, "y": y})
            elif act == "click":
                x, y = parse_xy(rest)
                plan.append({"i": i, "act": "click", "x": x, "y": y})
            elif act == "wheel":
                plan.append({"i": i, "act": "wheel", "delta": int(rest)})
            elif act in ("wait", "sleep"):
                ms = int(rest)
                if ms < 0:
                    raise ValueError("等待毫秒不能为负")
                plan.append({"i": i, "act": "wait", "ms": ms})
            elif act == "type":
                if not rest:
                    raise ValueError("type 后面要跟文本")
                plan.append({"i": i, "act": "type", "text": rest})
            elif act == "key":
                name = rest.lower()
                if name not in KEYS:
                    raise ValueError("不认识的按键: %r（可用: %s）" % (rest, "/".join(sorted(KEYS))))
                plan.append({"i": i, "act": "key", "key": name, "vk": KEYS[name]})
            else:
                raise ValueError("不认识的步骤动作: %r" % head)
        except Exception as e:
            errors.append({"i": i, "step": st, "error": str(e)})
    return plan, errors


def _user32():
    import ctypes
    return ctypes.WinDLL("user32", use_last_error=True)


def execute(plan):
    u = _user32()
    done = 0
    for st in plan:
        act = st["act"]
        if act == "move":
            u.SetCursorPos(int(st["x"]), int(st["y"]))
        elif act == "click":
            u.SetCursorPos(int(st["x"]), int(st["y"]))
            time.sleep(0.03)
            u.mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
            time.sleep(0.03)
            u.mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)
        elif act == "wheel":
            u.mouse_event(MOUSEEVENTF_WHEEL, 0, 0, int(st["delta"]), 0)
        elif act == "wait":
            time.sleep(st["ms"] / 1000.0)
        elif act == "type":
            for ch in st["text"]:
                vk_scan = u.VkKeyScanW(ord(ch))
                if vk_scan == -1 or vk_scan == 0xFFFF:
                    continue
                vk = vk_scan & 0xFF
                shift = (vk_scan >> 8) & 0xFF
                if shift & 1:
                    u.keybd_event(0x10, 0, 0, 0)
                u.keybd_event(vk, 0, 0, 0)
                u.keybd_event(vk, 0, KEYEVENTF_KEYUP, 0)
                if shift & 1:
                    u.keybd_event(0x10, 0, KEYEVENTF_KEYUP, 0)
                time.sleep(0.01)
        elif act == "key":
            vk = int(st["vk"])
            u.keybd_event(vk, 0, 0, 0)
            u.keybd_event(vk, 0, KEYEVENTF_KEYUP, 0)
        done += 1
        time.sleep(0.02)
    return done


def main():
    ap = argparse.ArgumentParser(description="脚本化键鼠宏（move/click/wheel/wait/type/key），基于 ctypes user32；先 --dry-run 校验再真跑",
                                 epilog="示例: win_click.py --steps \"click 600,400; wait 300; type hello; key enter\" --dry-run")
    ap.add_argument("--steps", required=True, help="步骤（; 或换行分隔），如 `click 600,400; wait 300; type hi; key enter`")
    ap.add_argument("--dry-run", action="store_true", help="只校验语法并打印计划，不真正操作鼠标键盘")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    steps = split_steps(a.steps)
    if not steps:
        print(json.dumps({"ok": False, "error": "没有解析到任何步骤"}, ensure_ascii=False) if a.json else "[!] 没有解析到任何步骤")
        return 2
    plan, errors = parse_steps(steps)
    if errors:
        msg = "；".join("#%d %s: %s" % (e["i"], e["step"], e["error"]) for e in errors)
        print(json.dumps({"ok": False, "error": msg, "errors": errors}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    if not a.dry_run and os.name != "nt":
        msg = "仅支持 Windows 桌面"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if a.json else "[!] " + msg)
        return 2
    executed = 0
    if not a.dry_run:
        executed = execute(plan)
    log = ["[%d] %s %s" % (p["i"], p["act"], {k: v for k, v in p.items() if k not in ("i", "act")}) for p in plan]
    log.append("[键鼠宏] %s，共 %d 步%s" % ("dry-run 校验通过" if a.dry_run else "已执行", len(plan), "" if a.dry_run else "（执行 %d 步）" % executed))
    payload = {"ok": True, "dry_run": bool(a.dry_run), "steps": len(plan), "executed": executed, "plan": plan}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else "\n".join(log))
    return 0


if __name__ == "__main__":
    sys.exit(main())