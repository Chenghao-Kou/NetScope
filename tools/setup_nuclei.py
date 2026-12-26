"""下载 Nuclei 官方发行版（校验 SHA256）、官方匹配模板库，并生成随包模板压缩包。"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from netscope.config import APP_DATA_DIR

VENDOR_DIR = ROOT / "vendor_tools" / "nuclei"
APPDATA_TPL = APP_DATA_DIR / "tools" / "nuclei-templates"


def _proxy_url() -> str | None:
    proxies = urllib.request.getproxies()
    p = proxies.get("https") or proxies.get("http")
    if not p:
        return None
    return p if "://" in p else f"http://{p}"


def download(url: str, dest: Path, label: str) -> None:
    print(f"[下载] {label}: {url}", flush=True)
    proxy = _proxy_url()
    handlers = [urllib.request.ProxyHandler({"http": proxy, "https": proxy})] if proxy else []
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "NetScope-Setup/1.1"})
    with opener.open(req, timeout=60) as resp, dest.open("wb") as out:
        total = int(resp.headers.get("Content-Length") or 0)
        done = 0
        while True:
            block = resp.read(256 * 1024)
            if not block:
                break
            out.write(block)
            done += len(block)
            if total and done % (4 * 1024 * 1024) < 300 * 1024:
                print(f"  ... {done / 1024 / 1024:.1f} / {total / 1024 / 1024:.1f} MB", flush=True)
    print(f"  完成 {dest.name}: {dest.stat().st_size / 1024 / 1024:.2f} MB", flush=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="netscope_nuclei_setup_"))
    try:
        print(f"工作临时目录：{work}", flush=True)
        req = urllib.request.Request("https://api.github.com/repos/projectdiscovery/nuclei/releases/latest", headers={"User-Agent": "NetScope-Setup/1.1"})
        proxy = _proxy_url()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}) if proxy else urllib.request.ProxyHandler({}))
        rel = json.loads(opener.open(req, timeout=40).read().decode("utf-8"))
        tag = rel["tag_name"]
        assets = {a["name"]: a["browser_download_url"] for a in rel["assets"]}
        zip_name = next(n for n in assets if n.endswith("_windows_amd64.zip"))
        sum_name = next(n for n in assets if "checksums.txt" in n)

        zip_path = work / zip_name
        sum_path = work / sum_name
        download(assets[sum_name], sum_path, "SHA256 校验表")
        download(assets[zip_name], zip_path, f"Nuclei {tag} windows_amd64")

        expected = ""
        for line in sum_path.read_text(encoding="utf-8").splitlines():
            if zip_name in line:
                expected = line.split()[0].strip().lower()
                break
        if not expected:
            raise RuntimeError("checksums.txt 中未找到对应压缩包条目")
        actual = sha256_file(zip_path)
        print(f"SHA256 期望: {expected}\nSHA256 实际: {actual}", flush=True)
        if actual != expected:
            raise RuntimeError("SHA256 校验失败！拒绝使用下载的 Nuclei 压缩包。")
        print("SHA256 官方校验通过。", flush=True)

        VENDOR_DIR.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zip_path) as zf:
            for member in zf.namelist():
                base = Path(member).name
                if base.lower() == "nuclei.exe" or base.upper().startswith("LICENSE") or base.upper().startswith("README"):
                    target = VENDOR_DIR / base
                    target.write_bytes(zf.read(member))
        exe = VENDOR_DIR / "nuclei.exe"
        if not exe.is_file():
            raise RuntimeError("解压后未找到 nuclei.exe")

        env = os.environ.copy()
        if proxy:
            env["HTTP_PROXY"] = proxy
            env["HTTPS_PROXY"] = proxy
        pver = subprocess.run([str(exe), "-version"], capture_output=True, text=True, env=env, timeout=30)
        print(f"nuclei -version 输出：\n{pver.stdout}\n{pver.stderr}", flush=True)

        # 帮助文本存档，确认参数名
        ph = subprocess.run([str(exe), "-h"], capture_output=True, text=True, env=env, timeout=30)
        (VENDOR_DIR / "nuclei-help.txt").write_text(ph.stdout + ph.stderr, encoding="utf-8")

        APPDATA_TPL.mkdir(parents=True, exist_ok=True)
        print(f"[模板库] 使用 Nuclei 官方 -update-templates 下载版本匹配模板到 {APPDATA_TPL} ...", flush=True)
        pt = subprocess.run(
            [str(exe), "-update-templates", "-ud", str(APPDATA_TPL)],
            capture_output=True, text=True, env=env, timeout=600,
        )
        print(pt.stdout[-2500:], flush=True)
        print(pt.stderr[-2500:], flush=True)
        yaml_count = sum(1 for _ in APPDATA_TPL.rglob("*.yaml"))
        print(f"模板库 yaml 文件数：{yaml_count}", flush=True)
        if yaml_count < 500:
            raise RuntimeError(f"模板库文件数异常（{yaml_count}），下载可能未完成。退出码 {pt.returncode}")

        # 打包压缩模板库供随软件分发（首次在别的电脑运行时按需解压）
        zip_out = VENDOR_DIR / "nuclei-templates.zip"
        print(f"[模板压缩包] 正在生成 {zip_out} ...", flush=True)
        with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for f in APPDATA_TPL.rglob("*"):
                if f.is_file():
                    zf.write(f, arcname=str(f.relative_to(APPDATA_TPL)).replace("\\", "/"))
        print(f"模板压缩包大小：{zip_out.stat().st_size / 1024 / 1024:.2f} MB", flush=True)

        meta = {
            "tag": tag,
            "sha256": actual,
            "template_yaml_count": yaml_count,
            "templates_zip_mb": round(zip_out.stat().st_size / 1024 / 1024, 2),
            "license_file": str(next((p for p in VENDOR_DIR.iterdir() if p.name.upper().startswith("LICENSE")), "")),
        }
        (VENDOR_DIR / "bundle_meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        print("Nuclei 与模板准备完成：", json.dumps(meta, ensure_ascii=False), flush=True)
        return 0
    finally:
        # 按用户规则用回收站清理临时下载目录
        try:
            subprocess.run(
                [sys.executable, r"C:\Users\User\.workbuddy\scripts\trash.py", str(work)],
                env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                timeout=60,
                check=False,
            )
        except Exception as exc:
            print(f"临时目录回收提示：{exc}", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
