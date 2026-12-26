"""v1.3.0 冻结版真机双语验证：

1. 分别以默认（zh-CN）与 `--lang en-US` 启动 dist/NetScope/NetScope.exe 真机 GUI；
2. 通过 Win32 EnumWindows 读取主窗口真实标题，确认中英文标题与 v1.3.0 版本号正确；
3. 确认窗口 Responding=True 后发送 WM_CLOSE 优雅关闭，断言退出码为 0；
4. 验证结束后确认用户真实 settings.json 未被写入测试语言。
"""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / "dist" / "NetScope" / "NetScope.exe"
USER32 = ctypes.windll.user32


def get_windows_for_pid(pid: int) -> list[int]:
    handles: list[int] = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def _cb(hwnd, _lparam):
        wpid = ctypes.c_ulong(0)
        USER32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
        if wpid.value == pid and USER32.IsWindowVisible(hwnd) and USER32.GetWindowTextLengthW(hwnd) > 0:
            handles.append(hwnd)
        return True

    USER32.EnumWindows(_cb, 0)
    return handles


def get_title(hwnd: int) -> str:
    length = USER32.GetWindowTextLengthW(hwnd)
    if length <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(length + 1)
    USER32.GetWindowTextW(hwnd, buf, length + 1)
    return buf.value


def is_responding(hwnd: int, timeout_ms: int = 3000) -> bool:
    """通过 SendMessageTimeoutW(WM_NULL) 探测主线程消息泵是否在响应（与 Windows 任务管理器判据一致）。"""

    result = ctypes.c_ulonglong(0)
    SMTO_ABORTIFHUNG = 0x0002
    ok = USER32.SendMessageTimeoutW(hwnd, 0x0000, 0, 0, SMTO_ABORTIFHUNG, timeout_ms, ctypes.byref(result))
    return bool(ok)


def run_case(tag: str, extra_args: list[str], expected_substr: str) -> dict:
    proc = subprocess.Popen([str(EXE), *extra_args], cwd=str(EXE.parent))
    title = ""
    responding = False
    deadline = time.monotonic() + 25.0
    hwnd = 0
    while time.monotonic() < deadline:
        handles = get_windows_for_pid(proc.pid)
        if handles and proc.poll() is None:
            hwnd = handles[0]
            time.sleep(4.0)  # 启动后再观察 4 秒，确认主窗口稳定响应
            title = get_title(hwnd)
            responding = is_responding(hwnd)
            break
        time.sleep(0.4)

    # 发送 WM_CLOSE 触发 Qt 正常关闭流程（含 ctx.shutdown_all 优雅回收线程）
    if hwnd:
        USER32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE

    code = None
    try:
        code = proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
        code = proc.wait(timeout=5)

    result = {
        "tag": tag,
        "title": title,
        "title_ok": expected_substr in title,
        "responding_before_close": responding,
        "exit_code": code,
        "ok": (expected_substr in title) and responding and code == 0,
    }
    print(json.dumps(result, ensure_ascii=False), flush=True)
    return result


def main() -> int:
    settings_p = Path(os.path.expandvars(r"%APPDATA%\NetScope\settings.json"))
    before = json.loads(settings_p.read_text(encoding="utf-8")).get("language")

    r1 = run_case("default", [], "NetScope 网络分析工作台  v1.3.0")
    time.sleep(1.0)
    r2 = run_case("en-US", ["--lang", "en-US"], "NetScope Network Analysis Workbench  v1.3.0")
    time.sleep(1.0)

    # 冻结版 --lang en-US 自检（内部同样跑双语页面构造）
    sc_out = ROOT / "dist" / "frozen_i18n_selfcheck.json"
    # --self-check <path> 会把完整报告写入指定 JSON 文件，无需捕获 stdout（窗口程序管道编码为 ANSI，避免解码冲突）
    sc = subprocess.run([str(EXE), "--lang", "en-US", "--self-check", str(sc_out)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    sc_data = json.loads(sc_out.read_text(encoding="utf-8"))
    after = json.loads(settings_p.read_text(encoding="utf-8")).get("language")

    summary = {
        "gui_zh_ok": r1["ok"],
        "gui_en_ok": r2["ok"],
        "frozen_selfcheck_rc": sc.returncode,
        "frozen_selfcheck_ok": bool(sc_data.get("ok")) and sc_data.get("version") == "1.3.0",
        "frozen_langs": sc_data.get("ui_check", {}).get("languages_checked"),
        "user_settings_language_unchanged": before == after and after is None,
    }
    summary["all_ok"] = all([summary["gui_zh_ok"], summary["gui_en_ok"], summary["frozen_selfcheck_rc"] == 0, summary["frozen_selfcheck_ok"], summary["user_settings_language_unchanged"]])
    print("SUMMARY:", json.dumps(summary, ensure_ascii=False), flush=True)
    sc_out.unlink(missing_ok=True)
    return 0 if summary["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
