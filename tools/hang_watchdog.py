"""GUI 假死看门狗（需以管理员权限运行，以便 py-spy 能打开目标进程）。

检测原理：向目标进程主窗口发送 WM_NULL（SendMessageTimeoutW，超时 300ms）。
窗口所在 UI 线程若阻塞在同步调用/锁/死循环上，将无法正常处理消息，导致超时。
一旦连续确认无响应超过阈值（默认 1.5s），立即：
  1. py-spy dump --native 抓取所有线程的 Python + C 调用栈；
  2. 记录当前子进程、TCP 连接、CPU 时间快照；
  3. 假死持续期间每 8 秒补抓一次，观察卡点是否变化（区分永久死锁与慢操作）。
"""
from __future__ import annotations

import argparse
import ctypes
import datetime
import os
import subprocess
import sys
import time
from pathlib import Path

import psutil
from ctypes import wintypes

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

WM_NULL = 0x0000
SMTO_ABORTIFHUNG = 0x0002


def find_main_hwnd(pid: int) -> int:
    """查找指定 PID 的可见顶层主窗口句柄。"""
    found = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
    def enum_proc(hwnd, lparam):
        if not user32.IsWindowVisible(hwnd):
            return True
        pid_buf = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_buf))
        if pid_buf.value == pid:
            length = user32.GetWindowTextLengthW(hwnd)
            if length > 0:
                found.append(hwnd)
                return False
        return True

    user32.EnumWindows(enum_proc, 0)
    return found[0] if found else 0


def ping_window(hwnd: int, timeout_ms: int = 300) -> tuple[bool, int]:
    """返回 (是否有响应, 本次耗时毫秒)。超时或窗口不存在视为无响应。"""
    result = wintypes.DWORD(0)
    start = time.perf_counter()
    ok = user32.SendMessageTimeoutW(
        hwnd, WM_NULL, 0, 0, SMTO_ABORTIFHUNG, timeout_ms, ctypes.byref(result)
    )
    elapsed_ms = int((time.perf_counter() - start) * 1000)
    if not user32.IsWindow(hwnd):
        return True, 0  # 窗口已关闭（程序正常退出）
    return (ok != 0), elapsed_ms


def capture_snapshot(pid: int, out_dir: Path, tag: str) -> Path:
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
    out_file = out_dir / f"hang_{tag}_{ts}.txt"
    lines = [f"=== Capture at {datetime.datetime.now().isoformat()} tag={tag} pid={pid} ===\n"]

    # 1. py-spy 栈抓取（管理员权限）：按“当前环境 Scripts → PATH → 用户 pip 安装位置”查找，不依赖任何机器特定路径
    import shutil as _shutil

    pyspy = Path(sys.executable).parent / "Scripts" / "py-spy.exe"
    if not pyspy.exists():
        _which = _shutil.which("py-spy")
        if _which:
            pyspy = Path(_which)
    if not pyspy.exists():
        _user_base = Path(os.environ.get("APPDATA", "")) / "Python"
        for _cand in sorted(_user_base.glob("Python3*/Scripts/py-spy.exe"), reverse=True):
            pyspy = _cand
            break
    for extra_args, label in [(["--native"], "native"), ([], "python_only")]:
        try:
            r = subprocess.run(
                [str(pyspy), "dump", *extra_args, "--pid", str(pid)],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
            )
            lines.append(f"\n--- py-spy dump ({label}) rc={r.returncode} ---\n{r.stdout}\n{r.stderr}\n")
        except Exception as exc:
            lines.append(f"\n--- py-spy ({label}) failed: {exc} ---\n")

    # 2. 子进程与网络连接
    try:
        proc = psutil.Process(pid)
        lines.append(f"\n--- Process CPU={proc.cpu_times()} memory={proc.memory_info()} threads={proc.num_threads()} ---\n")
        children = proc.children(recursive=True)
        lines.append(f"--- Children ({len(children)}) ---\n")
        for c in children:
            try:
                lines.append(f"  pid={c.pid} name={c.name()} cpu={c.cpu_times()} cmd={c.cmdline()}\n")
            except Exception:
                pass
        conns = proc.net_connections(kind="inet")
        lines.append(f"--- TCP/UDP connections ({len(conns)}) ---\n")
        for c in conns[:80]:
            lines.append(f"  {c.laddr} -> {c.raddr} {c.status}\n")
        # 线程 CPU 排名
        t_cpu = sorted(proc.threads(), key=lambda t: t.user_time + t.system_time, reverse=True)[:12]
        lines.append("--- Top threads by total CPU time (tid, user_s, sys_s) ---\n")
        for t in t_cpu:
            lines.append(f"  {t.id} user={t.user_time:.2f} sys={t.system_time:.2f}\n")
    except Exception as exc:
        lines.append(f"\n--- psutil snapshot failed: {exc} ---\n")

    out_file.write_text("".join(lines), encoding="utf-8")
    print(f"[watchdog] captured -> {out_file}", flush=True)
    return out_file


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--threshold", type=float, default=1.5)
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    out_dir = root / "diag_dumps"
    out_dir.mkdir(exist_ok=True)
    log_file = out_dir / "watchdog.log"

    def log(msg: str) -> None:
        line = f"[{datetime.datetime.now().strftime('%H:%M:%S.%f')[:-3]}] {msg}"
        print(line, flush=True)
        with log_file.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    log(f"watchdog started for pid={args.pid}, pid_running={psutil.pid_exists(args.pid)}")
    hwnd = 0
    hung_since: float | None = None
    last_capture = 0.0
    capture_idx = 0

    while True:
        if not psutil.pid_exists(args.pid):
            log("target process exited, watchdog stopping")
            break
        if not hwnd or not user32.IsWindow(hwnd):
            hwnd = find_main_hwnd(args.pid)
        if not hwnd:
            time.sleep(0.5)
            continue

        responsive, ms = ping_window(hwnd, timeout_ms=300)
        now = time.perf_counter()
        if not responsive:
            if hung_since is None:
                hung_since = now
                log(f"UI unresponsive started (hwnd={hwnd}, ping={ms}ms)")
            dur = now - hung_since
            if dur >= args.threshold and (now - last_capture) >= (8.0 if capture_idx > 0 else 0.0):
                capture_idx += 1
                log(f"still hung for {dur:.1f}s -> capture #{capture_idx}")
                try:
                    capture_snapshot(args.pid, out_dir, f"{capture_idx:02d}")
                except Exception as exc:
                    log(f"capture failed: {exc}")
                last_capture = time.perf_counter()
        else:
            if hung_since is not None:
                dur = now - hung_since
                log(f"UI recovered after {dur:.1f}s (last ping={ms}ms), captures={capture_idx}")
            hung_since = None
            capture_idx = 0
            last_capture = 0.0

        time.sleep(0.3)


if __name__ == "__main__":
    main()
