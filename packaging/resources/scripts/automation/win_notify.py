#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""win_notify.py — 桌面提醒：跑完脚本响一声 / 弹个提示框（CTFkit · automation 方向 · 桌面 RPA）

流水线最后一步常用：跑完提醒你回来看结果。
  --beep  响系统提示音（winsound.MessageBeep，非 Windows 静默跳过）
  --box   弹 Windows MessageBox（阻塞直到点「确定」，仅 Windows）
都不给时只在控制台打印一行。

用法示例：
    python scripts/automation/win_notify.py --text "流水线完成" --beep
    python scripts/automation/win_notify.py --text "流水线完成" --beep --box
"""
import argparse
import json
import os
import sys


def main():
    ap = argparse.ArgumentParser(description="桌面提醒：打印一行 + 可选系统提示音(--beep) / 弹窗(--box，阻塞，仅 Windows)",
                                 epilog="示例: win_notify.py --text \"流水线跑完了\" --beep")
    ap.add_argument("--text", required=True, help="提醒内容")
    ap.add_argument("--title", default="CTFkit", help="弹窗标题（默认 CTFkit）")
    ap.add_argument("--beep", action="store_true", help="响系统提示音")
    ap.add_argument("--box", action="store_true", help="弹 MessageBox 提示框（阻塞；仅 Windows）")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    log = "[提醒] %s" % a.text
    beeped, box_shown = False, False
    if a.box and os.name != "nt":
        print(json.dumps({"ok": False, "error": "--box 仅支持 Windows"}, ensure_ascii=False) if a.json else "[!] --box 仅支持 Windows")
        return 2
    if a.beep:
        try:
            if os.name == "nt":
                import winsound
                winsound.MessageBeep(0x00000040)   # MB_ICONINFORMATION
                beeped = True
        except Exception:
            beeped = False
        log += "（已响提示音）"
    if a.box:
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, a.text, a.title, 0x40)   # MB_ICONINFORMATION | MB_OK
            box_shown = True
        except Exception as e:
            log += "（弹窗失败: %s）" % e
    payload = {"ok": True, "text": a.text, "beeped": beeped, "box_shown": box_shown}
    print(json.dumps(payload, ensure_ascii=False, indent=1) if a.json else log)
    return 0


if __name__ == "__main__":
    sys.exit(main())