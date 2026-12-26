"""启动打包后的 NetScope.exe GUI，确认主窗口创建且能响应 WM_CLOSE 优雅退出。"""
from __future__ import annotations

import ctypes
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / "dist" / "NetScope" / "NetScope.exe"
ERR_LOG = Path.home() / "AppData" / "Roaming" / "NetScope" / "errors.log"


def find_main_window_hwnd(pid: int) -> tuple[int, str]:
    user32 = ctypes.windll.user32
    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
    found: list[tuple[int, str]] = []

    def cb(hwnd, lparam):
        wpid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
        if wpid.value == pid and user32.IsWindowVisible(hwnd):
            length = user32.GetWindowTextLengthW(hwnd)
            if length > 0:
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                found.append((int(hwnd), buf.value))
        return True

    proc_cb = WNDENUMPROC(cb)
    user32.EnumWindows(proc_cb, 0)
    return found[0] if found else (0, "")


def post_close(hwnd: int) -> bool:
    WM_CLOSE = 0x0010
    return bool(ctypes.windll.user32.PostMessageW(hwnd, WM_CLOSE, 0, 0))


def main() -> int:
    before_size = ERR_LOG.stat().st_size if ERR_LOG.exists() else 0
    proc = subprocess.Popen([str(EXE)], cwd=str(EXE.parent))
    hwnd = 0
    title = ""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            print(f"FAIL: 进程提前退出，code={proc.returncode}")
            return 1
        hwnd, title = find_main_window_hwnd(proc.pid)
        if hwnd:
            break
        time.sleep(0.4)

    if not hwnd:
        print("FAIL: 20 秒内未找到可见主窗口")
        proc.kill()
        return 1

    print(f"主窗口已出现：HWND={hwnd}, 标题={title!r}，保持运行 6 秒验证稳定性…", flush=True)
    time.sleep(6)
    alive = proc.poll() is None
    print(f"6 秒后进程存活：{alive}", flush=True)
    if not alive:
        return 1

    post_close(hwnd)
    try:
        rc = proc.wait(timeout=12)
    except subprocess.TimeoutExpired:
        print("FAIL: WM_CLOSE 后 12 秒内未退出")
        proc.kill()
        return 1

    after_size = ERR_LOG.stat().st_size if ERR_LOG.exists() else 0
    print(f"GUI 优雅退出返回码：{rc}；errors.log 大小变化：{before_size} -> {after_size}", flush=True)
    ok = rc == 0 and after_size == before_size and "NetScope" in title
    print("FROZEN GUI SMOKE:", "PASS" if ok else "FAIL", flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
