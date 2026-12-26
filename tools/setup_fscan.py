"""下载 fscan 官方 v2.2.4（SHA256 校验），并在隔离临时目录读取 -help 帮助文本（绝不无参数运行扫描）。"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "vendor_tools" / "fscan"
TAG = "v2.2.4"
VER = TAG.lstrip("v")
FILES = [f"fscan_{VER}_windows_x64.exe", f"fscan-web_{VER}_windows_x64.exe"]
BASE_URL = f"https://github.com/shadow1ng/fscan/releases/download/{TAG}"


def proxy_url() -> str | None:
    proxies = urllib.request.getproxies()
    p = proxies.get("https") or proxies.get("http")
    return (p if "://" in p else f"http://{p}") if p else None


def download(url: str, dest: Path) -> None:
    proxy = proxy_url()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}) if proxy else urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": "NetScope-Setup/1.1"})
    with opener.open(req, timeout=60) as r, dest.open("wb") as w:
        while True:
            b = r.read(256 * 1024)
            if not b:
                break
            w.write(b)
    print(f"下载完成 {dest.name}: {dest.stat().st_size / 1024 / 1024:.2f} MB", flush=True)


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="fscan_setup_"))
    try:
        sum_file = work / "checksums.txt"
        download(f"{BASE_URL}/checksums.txt", sum_file)
        sums = {}
        for line in sum_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                sums[parts[-1].lstrip("*")] = parts[0].lower()

        for name in FILES:
            expected = sums.get(name, "")
            if not expected:
                raise RuntimeError(f"checksums.txt 缺少 {name}")
            dest_dl = work / name
            download(f"{BASE_URL}/{name}", dest_dl)
            h = hashlib.sha256(dest_dl.read_bytes()).hexdigest()
            print(f"{name} SHA256 匹配: {h == expected} ({h[:16]}...)", flush=True)
            if h != expected:
                raise RuntimeError(f"{name} SHA256 校验失败！")
            target_name = "fscan.exe" if name.startswith("fscan_") else "fscan-web.exe"
            target = OUT_DIR / target_name
            target.write_bytes(dest_dl.read_bytes())

            # 隔离临时 cwd 下用 -help 打印帮助（Go flag 包遇到 -help 直接打印并退出，不执行扫描）
            iso_cwd = work / ("run_" + target_name.replace(".", "_"))
            iso_cwd.mkdir()
            proc = subprocess.run([str(target), "-help"], capture_output=True, text=True, cwd=str(iso_cwd), timeout=15, encoding="utf-8", errors="replace")
            help_text = (proc.stdout or "") + "\n" + (proc.stderr or "")
            help_name = "fscan_help.txt" if target_name == "fscan.exe" else "fscan_web_help.txt"
            (OUT_DIR / help_name).write_text(help_text, encoding="utf-8")
            leftover = [p.name for p in iso_cwd.iterdir()]
            print(f"{target_name} -help 退出码 {proc.returncode}，隔离目录残留文件 {leftover}，帮助长度 {len(help_text)}", flush=True)
        return 0
    finally:
        subprocess.run(
            [sys.executable, r"C:\Users\User\.workbuddy\scripts\trash.py", str(work)],
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            timeout=60,
            check=False,
        )


if __name__ == "__main__":
    raise SystemExit(main())
