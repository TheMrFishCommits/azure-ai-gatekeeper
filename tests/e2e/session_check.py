"""What a process in a user's desktop session sees of that session (CI only).

Run as the user, in the user's interactive session (a "run only when the user is
logged on" task). Reports, as one JSON file and deciding nothing:

* the session this process runs in, and its user name;
* whether the session has a taskbar (``Shell_TrayWnd``), i.e. a desktop shell;
* every top-level window of the given processes (class, title, visible);
* for each pystray tray window of those processes (class
  ``<name><number>SystemTrayIcon``), whether the notification area knows an icon
  of that window (``Shell_NotifyIconGetRect``; S_OK means the icon was added).

Standard library only.

Usage: python -I session_check.py --pid 1234 [--pid 5678] --out result.json
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import re

_TRAY_CLASS = re.compile(r"^(?P<name>.+?)(?P<number>\d+)SystemTrayIcon$")


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _NOTIFYICONIDENTIFIER(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("guidItem", _GUID),
    ]


def _session_id() -> int:
    session = wintypes.DWORD(0)
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)):  # type: ignore[attr-defined]
        return -1
    return int(session.value)


def _windows_of(pids: set[int]) -> list[dict[str, object]]:
    user32 = ctypes.windll.user32  # type: ignore[attr-defined]
    found: list[dict[str, object]] = []
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _visit(hwnd: int, _lparam: int) -> bool:
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
        if int(pid.value) in pids:
            class_name = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(wintypes.HWND(hwnd), class_name, 256)
            title = ctypes.create_unicode_buffer(512)
            user32.GetWindowTextW(wintypes.HWND(hwnd), title, 512)
            found.append(
                {
                    "hwnd": int(hwnd),
                    "pid": int(pid.value),
                    "class": class_name.value,
                    "title": title.value,
                    "visible": bool(user32.IsWindowVisible(wintypes.HWND(hwnd))),
                }
            )
        return True

    user32.EnumWindows(callback_type(_visit), 0)
    return found


def _tray_icon_known(hwnd: int, uid: int) -> dict[str, object]:
    shell32 = ctypes.windll.shell32  # type: ignore[attr-defined]
    shell32.Shell_NotifyIconGetRect.restype = ctypes.c_long
    ident = _NOTIFYICONIDENTIFIER()
    ident.cbSize = ctypes.sizeof(_NOTIFYICONIDENTIFIER)
    ident.hWnd = hwnd
    ident.uID = uid
    rect = wintypes.RECT()
    hresult = int(shell32.Shell_NotifyIconGetRect(ctypes.byref(ident), ctypes.byref(rect)))
    return {
        "uid": uid,
        "hresult": f"0x{hresult & 0xFFFFFFFF:08X}",
        "known": hresult == 0,
        "rect": [rect.left, rect.top, rect.right, rect.bottom],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, action="append", default=[])
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    user32 = ctypes.windll.user32  # type: ignore[attr-defined]
    user32.FindWindowW.restype = wintypes.HWND
    taskbar = user32.FindWindowW("Shell_TrayWnd", None)
    windows = _windows_of(set(args.pid))
    tray: list[dict[str, object]] = []
    for window in windows:
        match = _TRAY_CLASS.match(str(window["class"]))
        if not match:
            continue
        # pystray adds its icon with uID 0 (the identifier it passes is not a field
        # of NOTIFYICONDATAW); the number in the class name is tried as well.
        checks = [_tray_icon_known(int(window["hwnd"]), 0)]
        number = int(match.group("number")) & 0xFFFFFFFF
        if number:
            checks.append(_tray_icon_known(int(window["hwnd"]), number))
        tray.append({"hwnd": window["hwnd"], "pid": window["pid"], "class": window["class"], "checks": checks})

    observed = {
        "username": os.environ.get("USERNAME", ""),
        "pid": os.getpid(),
        "session_id": _session_id(),
        "taskbar": bool(taskbar),
        "windows": windows,
        "tray_windows": tray,
        "tray_icon_known": any(bool(c["known"]) for t in tray for c in t["checks"]),  # type: ignore[attr-defined]
    }
    Path(args.out).write_text(json.dumps(observed, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
