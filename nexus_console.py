# -*- coding: utf-8 -*-
"""
ตัวช่วยแสดงผลบนหน้าจอ (console) ให้อ่านง่ายตอน demo
- เปิด ANSI escape sequence บน Windows เพื่อให้แสดงสีได้
- บังคับ stdout เป็น UTF-8
- ฟังก์ชัน log() ที่ใส่เวลาและสีตามระดับความสำคัญ
"""

from __future__ import annotations

import os
import sys
import time

_ENABLED = True


class C:
    """รหัสสี ANSI"""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    GREY = "\033[90m"
    BG_BLUE = "\033[44m"


def setup() -> None:
    """เรียกครั้งเดียวตอนเริ่มโปรแกรม"""
    global _ENABLED
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    if os.name == "nt":
        # เปิดโหมด Virtual Terminal ของ Windows Console เพื่อให้สีทำงาน
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            k32.SetConsoleMode(k32.GetStdHandle(-11), 7)
        except Exception:
            _ENABLED = False

    if not sys.stdout.isatty():
        _ENABLED = False


def paint(text: str, *codes: str) -> str:
    if not _ENABLED or not codes:
        return text
    return "".join(codes) + text + C.RESET


def ts() -> str:
    return time.strftime("%H:%M:%S")


def log(msg: str, color: str = "") -> None:
    stamp = paint(f"[{ts()}]", C.GREY)
    print(f"{stamp} {paint(msg, color) if color else msg}", flush=True)


def banner(title: str, subtitle: str = "") -> None:
    line = "=" * 74
    print(paint(line, C.CYAN), flush=True)
    print(paint(f"  {title}", C.BOLD, C.CYAN), flush=True)
    if subtitle:
        print(paint(f"  {subtitle}", C.GREY), flush=True)
    print(paint(line, C.CYAN), flush=True)


def code_color(code: int) -> str:
    """สีของ status code ตามคลาส"""
    return {1: C.BLUE, 2: C.GREEN, 3: C.MAGENTA, 4: C.YELLOW, 5: C.RED}.get(code // 100, "")
