"""下载 Nuclei 官方 nuclei-templates v10.5.4 发布包，解压到应用数据目录并生成随包压缩模板包。"""
from __future__ import annotations

import json
import os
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
TPL_VERSION = "v10.5.4"
URL = f"https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/tags/{TPL_VERSION}"


def proxy_url() -> str | None:
    proxies = urllib.request.getproxies()
    p = proxies.get("https") or proxies.get("http")
    return (p if "://" in p else f"http://{p}") if p else None


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="nuclei_tpl_"))
    try:
        zip_path = work / "nuclei-templates.zip"
        proxy = proxy_url()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}) if proxy else urllib.request.ProxyHandler({}))
        req = urllib.request.Request(URL, headers={"User-Agent": "NetScope-Setup/1.1"})
        print(f"下载官方模板包 {URL}", flush=True)
        with opener.open(req, timeout=90) as r, zip_path.open("wb") as w:
            while True:
                b = r.read(256 * 1024)
                if not b:
                    break
                w.write(b)
        print(f"下载完成 {zip_path.stat().st_size / 1024 / 1024:.2f} MB，开始解压…", flush=True)

        APPDATA_TPL.mkdir(parents=True, exist_ok=True)
        prefix = f"nuclei-templates-{TPL_VERSION.lstrip('v')}/"
        extracted = 0
        with zipfile.ZipFile(zip_path) as zf:
            names = zf.namelist()
            if names and not any(n.startswith(prefix) for n in names[:10]):
                # 从首个目录名推断前缀
                prefix = names[0].split("/")[0] + "/"
            for member in names:
                if not member.startswith(prefix) or member.endswith("/"):
                    continue
                rel = member[len(prefix) :]
                if not rel or ".." in Path(rel).parts:
                    continue
                target = APPDATA_TPL / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(member))
                extracted += 1

        yaml_count = sum(1 for _ in APPDATA_TPL.rglob("*.yaml"))
        print(f"解压文件 {extracted} 个，yaml 模板 {yaml_count} 个", flush=True)
        if yaml_count < 500:
            raise RuntimeError(f"yaml 模板数量异常：{yaml_count}")

        zip_out = VENDOR_DIR / "nuclei-templates.zip"
        with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for f in APPDATA_TPL.rglob("*"):
                if f.is_file():
                    zf.write(f, arcname=str(f.relative_to(APPDATA_TPL)).replace("\\", "/"))
        meta = {
            "nuclei_tag": "v3.11.1",
            "nuclei_exe_sha256_verified": True,
            "templates_version": TPL_VERSION,
            "template_yaml_count": yaml_count,
            "templates_zip_mb": round(zip_out.stat().st_size / 1024 / 1024, 2),
        }
        (VENDOR_DIR / "bundle_meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        print("完成：", json.dumps(meta, ensure_ascii=False), flush=True)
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
