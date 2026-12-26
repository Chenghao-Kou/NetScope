from __future__ import annotations

import os
import subprocess
import threading
import time
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QThread, Signal

from .config import APP_DATA_DIR
from .utils import CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, decode_console, strip_ansi, terminate_process_tree

ProgressFn = Callable[[int, str], None]


class FunctionWorker(QThread):
    """Run a pure-Python callable(progress_cb, cancel_event) off the UI thread."""

    progress = Signal(int, str)
    result = Signal(object)
    error = Signal(str)
    event = Signal(object)

    def __init__(self, fn: Callable, parent=None, pass_emitter: bool = False) -> None:
        super().__init__(parent)
        self._fn = fn
        self._pass_emitter = pass_emitter
        self.cancel_event = threading.Event()

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        try:
            if self._pass_emitter:
                value = self._fn(lambda p, m: self.progress.emit(int(p), str(m)), self.cancel_event, self.event.emit)
            else:
                value = self._fn(lambda p, m: self.progress.emit(int(p), str(m)), self.cancel_event)
            self.result.emit(value)
        except Exception as exc:
            import traceback

            tb = traceback.format_exc()
            try:
                APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
                with (APP_DATA_DIR / "errors.log").open("a", encoding="utf-8") as fh:
                    fh.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] {tb}\n")
            except OSError:
                pass
            self.error.emit(f"{type(exc).__name__}: {exc}")


class StreamProcessWorker(QThread):
    """Stream a subprocess stdout/stderr in real time without shell=True."""

    line = Signal(str)
    finished_code = Signal(int, float, bool)  # exit_code, elapsed_seconds, cancelled
    failed_to_start = Signal(str)

    def __init__(self, command: list[str], cwd: str | None = None, extra_env: dict[str, str] | None = None, parent=None) -> None:
        super().__init__(parent)
        self.command = list(command)
        self.cwd = cwd
        self.extra_env = extra_env or {}
        self._cancelled = False
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()

    def cancel(self) -> bool:
        with self._lock:
            self._cancelled = True
            proc = self._proc
        if proc is not None and proc.poll() is None:
            terminate_process_tree(proc.pid)
            return True
        return False

    def run(self) -> None:
        started = time.perf_counter()
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env.update(self.extra_env)
        try:
            with self._lock:
                if self._cancelled:
                    self.finished_code.emit(-1, 0.0, True)
                    return
                self._proc = subprocess.Popen(
                    self.command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    cwd=self.cwd,
                    env=env,
                    bufsize=0,
                    creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
                )
        except (FileNotFoundError, OSError) as exc:
            self.failed_to_start.emit(str(exc))
            self.finished_code.emit(127, time.perf_counter() - started, self._cancelled)
            return

        proc = self._proc
        buf = bytearray()
        try:
            while True:
                block = proc.stdout.read1(65536) if hasattr(proc.stdout, "read1") else proc.stdout.read(4096)
                if not block:
                    break
                buf.extend(block)
                while True:
                    idx = buf.find(b"\n")
                    if idx < 0:
                        break
                    raw_line = bytes(buf[:idx]).rstrip(b"\r")
                    del buf[: idx + 1]
                    self.line.emit(strip_ansi(decode_console(raw_line)))
                if len(buf) > 262144:
                    self.line.emit(strip_ansi(decode_console(bytes(buf))))
                    buf.clear()
            if buf:
                self.line.emit(strip_ansi(decode_console(bytes(buf))))
            code = proc.wait(timeout=5)
        except Exception as exc:
            self.line.emit(f"[NetScope] 读取进程输出异常：{exc}")
            code = -1
        finally:
            try:
                if proc.stdout:
                    proc.stdout.close()
            except OSError:
                pass
        elapsed = time.perf_counter() - started
        self.finished_code.emit(int(code if code is not None else -1), elapsed, self._cancelled)
