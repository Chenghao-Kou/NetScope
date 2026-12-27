"""跨平台临时文件清理辅助：优先移入系统回收站（Windows Recycle Bin / freedesktop Trash），失败则退回普通删除。

开发脚本/测试用到的临时目录均通过 `recycle(path)` 清理，避免直接永久删除；本模块不依赖任何机器特定的外部脚本路径。
命令行用法：python tools/recycle.py <path> [<path> ...]
"""

from __future__ import annotations

import ctypes
import os
import shutil
import sys
from pathlib import Path

FO_DELETE = 3
FOF_ALLOWUNDO = 0x0040
FOF_NOCONFIRMATION = 0x0010
FOF_SILENT = 0x0004
FOF_NOERRORUI = 0x0400


def try_trash(path: Path) -> bool:
    """尝试把 path 移入系统回收站；成功返回 True。"""

    if not path.exists():
        return True
    if os.name == "nt":
        try:
            SHFileOperationW = ctypes.windll.shell32.SHFileOperationW
        except Exception:
            return False

        class SHFILEOPSTRUCTW(ctypes.Structure):
            _fields_ = [
                ("hwnd", ctypes.c_void_p),
                ("wFunc", ctypes.c_uint),
                ("pFrom", ctypes.c_wchar_p),
                ("pTo", ctypes.c_wchar_p),
                ("fFlags", ctypes.c_ushort),
                ("fAnyOperationsAborted", ctypes.c_int),
                ("hNameMappings", ctypes.c_void_p),
                ("lpszProgressTitle", ctypes.c_wchar_p),
            ]

        src = str(path.resolve()) + "\0\0"
        op = SHFILEOPSTRUCTW(0, FO_DELETE, src, None, FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI, 0, None, None)
        rc = SHFileOperationW(ctypes.byref(op))
        return rc == 0 and not op.fAnyOperationsAborted and not path.exists()
    # Linux / macOS：若系统有 gio 则用 freedesktop 回收站，否则直接失败交由调用方兜底
    try:
        import subprocess

        if shutil.which("gio"):
            r = subprocess.run(["gio", "trash", str(path)], capture_output=True)
            return r.returncode == 0
    except Exception:
        pass
    return False


def recycle(path: str | os.PathLike) -> bool:
    """把路径移入回收站；回收站不可用时退回 shutil.rmtree/unlink。返回是否已清理成功。"""

    p = Path(path)
    if not p.exists():
        return True
    try:
        if try_trash(p):
            return True
    except Exception:
        pass
    # 兜底：普通删除
    try:
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        else:
            p.unlink(missing_ok=True)
        return not p.exists()
    except Exception:
        return False


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: python tools/recycle.py <path> [...]", file=sys.stderr)
        return 2
    ok = 0
    for a in args:
        if recycle(a):
            ok += 1
            print(f"recycled: {a}")
    return 0 if ok == len(args) else 1


if __name__ == "__main__":
    raise SystemExit(main())
