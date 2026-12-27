"""替换 GitHub Release v1.3.1 中的便携 ZIP 资产（先删旧 asset 再上传最新的）。

用法：.venv/Scripts/python.exe -X utf8 tools/release_replace_asset.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OWNER, REPO, TAG = "Chenghao-Kou", "NetScope", "v1.3.1"
API = "https://api.github.com"


def _token() -> str:
    p = subprocess.run(["git", "credential", "fill"], input="protocol=https\nhost=github.com\n\n", capture_output=True, text=True, timeout=15)
    for line in p.stdout.splitlines():
        if line.startswith("password="):
            return line.split("=", 1)[1].strip()
    raise RuntimeError("no token")


def req(method: str, url: str, tok: str, data: bytes | None = None, ctype: str | None = None, timeout: float = 600.0):
    if not url.startswith("http"):
        url = API + url
    h = {"Authorization": f"Bearer {tok}", "User-Agent": "NetScope-Publisher", "Accept": "application/vnd.github+json"}
    if ctype:
        h["Content-Type"] = ctype
    r = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as f:
            return f.status, f.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def main() -> int:
    tok = _token()
    zip_path = ROOT / "dist" / f"NetScope-{TAG}-win64-bundled-Nmap.zip"
    if not zip_path.is_file():
        raise SystemExit(f"missing {zip_path}")
    code, body = req("GET", f"/repos/{OWNER}/{REPO}/releases/tags/{TAG}", tok)
    rel = json.loads(body)
    print("release:", rel.get("html_url"))
    for a in rel.get("assets", []):
        if a.get("name") == zip_path.name:
            c, _b = req("DELETE", a["url"], tok)
            print("delete old asset:", a["name"], "->", c)
    up = rel["upload_url"].split("{", 1)[0] + "?name=" + urllib.parse.quote(zip_path.name)
    raw = zip_path.read_bytes()
    print("uploading new", zip_path.name, f"{len(raw)/1024/1024:.1f} MB ...")
    code, body = req("POST", up, tok, data=raw, ctype="application/zip")
    print("upload ->", code, json.loads(body).get("browser_download_url") if code in (200, 201) else body[:300])
    code, body = req("GET", f"/repos/{OWNER}/{REPO}/releases/tags/{TAG}", tok)
    rel = json.loads(body)
    print("assets now:", [(a["name"], a["size"], a["browser_download_url"]) for a in rel.get("assets", [])])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
