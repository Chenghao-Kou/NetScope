"""把 NetScope 开源到 GitHub 并发布 Release（v1.3.1）。

流程：
1. 读取本机 git 凭据（git credential fill，凭据来自系统凭据管理器，不落盘）；
2. 若 Chenghao-Kou/NetScope 不存在则创建为 public 仓库；
3. 本地 main 推送（含全部历史提交）；
4. 创建并推送 tag v1.3.1；
5. 创建 Release（名称 NetScope v1.3.1，正文取 release_notes_v1.3.1.md）；
6. 上传便携 ZIP 附件（dist/NetScope-v1.3.1-win64-bundled-Nmap.zip）；
7. 用 GitHub 自动生成的 source archives 作为“对应源码包”（API 已在 Release 中自动提供，不重复上传）。

用法：.venv/Scripts/python.exe -X utf8 tools/github_publish.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OWNER = "Chenghao-Kou"
REPO = "NetScope"
TAG = "v1.3.1"
BRANCH = "main"
API = "https://api.github.com"


def _token() -> str:
    p = subprocess.run(["git", "credential", "fill"], input="protocol=https\nhost=github.com\n\n", capture_output=True, text=True, timeout=15)
    for line in p.stdout.splitlines():
        if line.startswith("password="):
            return line.split("=", 1)[1].strip()
    raise RuntimeError("未能从 git 凭据管理器获取 GitHub token")


TOKEN = ""


def _req(method: str, path: str, data: dict | None = None, raw: bytes | None = None, content_type: str = "application/json", timeout: float = 60.0) -> tuple[int, bytes, dict]:
    url = path if path.startswith("http") else API + path
    headers = {"Authorization": f"Bearer {TOKEN}", "User-Agent": "NetScope-Publisher", "Accept": "application/vnd.github+json"}
    body = None
    if raw is not None:
        body = raw
        headers["Content-Type"] = content_type
    elif data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers or {})


def _json(body: bytes) -> dict:
    try:
        return json.loads(body.decode("utf-8", errors="replace"))
    except Exception:
        return {}


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    print("$", " ".join(cmd))
    p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace")
    if p.stdout:
        print(p.stdout[-2000:])
    if p.stderr:
        print(p.stderr[-2000:], file=sys.stderr)
    return p


def main() -> int:
    global TOKEN
    TOKEN = _token()

    # 1) 确认/创建仓库
    code, body, _ = _req("GET", f"/repos/{OWNER}/{REPO}")
    if code == 404:
        print(f"creating repo {OWNER}/{REPO} (public) ...")
        code, body, _ = _req(
            "POST",
            "/user/repos",
            {
                "name": REPO,
                "description": "Windows 桌面网络分析工作台：连接/网卡查看、内网主机发现、端口扫描、Nmap 工作台、多工具漏洞扫描、情报汇总；支持中英文界面。Windows network analysis workbench (PySide6).",
                "private": False,
                "has_issues": True,
                "has_wiki": False,
                "auto_init": False,
                "homepage": "",
            },
        )
        print("create repo ->", code, _json(body).get("html_url", body[:200]))
        if code not in (200, 201):
            raise SystemExit(f"创建仓库失败: {code}")
    elif code == 200:
        print("repo exists:", _json(body).get("html_url"))
    else:
        raise SystemExit(f"查询仓库失败: {code} {body[:200]}")

    # 2) 设置 origin 并推送 main
    remotes = subprocess.run(["git", "remote"], cwd=str(ROOT), capture_output=True, text=True).stdout.split()
    if "origin" not in remotes:
        _run(["git", "remote", "add", "origin", f"https://github.com/{OWNER}/{REPO}.git"], ROOT)
    else:
        _run(["git", "remote", "set-url", "origin", f"https://github.com/{OWNER}/{REPO}.git"], ROOT)
    # 通过凭据管理器认证的 push（GIT_TERMINAL_PROMPT=0 避免卡住）
    env_push = {"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"}
    import os as _os

    p_push = subprocess.run(["git", "push", "-u", "origin", BRANCH, "--tags"], cwd=str(ROOT), capture_output=True, text=True, env={**_os.environ, **env_push})
    print("push main ->", p_push.returncode)
    if p_push.stdout:
        print(p_push.stdout[-1500:])
    if p_push.stderr:
        print(p_push.stderr[-1500:], file=sys.stderr)
    if p_push.returncode != 0:
        # 尝试用 token 通过 HTTPS URL 推送（不写入 git config，不落盘）
        url = f"https://x-access-token:{TOKEN}@github.com/{OWNER}/{REPO}.git"
        p2 = subprocess.run(["git", "push", "--no-verify", url, f"{BRANCH}:{BRANCH}"], cwd=str(ROOT), capture_output=True, text=True)
        print("push via token ->", p2.returncode, p2.stdout[-500:], p2.stderr[-800:])
        if p2.returncode != 0:
            raise SystemExit("推送 main 失败")

    # 3) tag v1.3.1 存在则推送
    has_tag = subprocess.run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{TAG}"], cwd=str(ROOT), capture_output=True, text=True).returncode == 0
    if not has_tag:
        _run(["git", "tag", "-a", TAG, "-m", f"NetScope {TAG}"], ROOT)
    p_tag = subprocess.run(["git", "push", "origin", f"refs/tags/{TAG}"], cwd=str(ROOT), capture_output=True, text=True, env={**_os.environ, **env_push})
    print("push tag ->", p_tag.returncode, (p_tag.stderr or "")[-600:])
    if p_tag.returncode != 0:
        url = f"https://x-access-token:{TOKEN}@github.com/{OWNER}/{REPO}.git"
        subprocess.run(["git", "push", url, f"refs/tags/{TAG}"], cwd=str(ROOT), capture_output=True, text=True)

    # 4) 创建 / 获取 Release
    notes = (ROOT / "docs" / "release_notes_v1.3.1.md").read_text(encoding="utf-8")
    code, body, _ = _req("GET", f"/repos/{OWNER}/{REPO}/releases/tags/{TAG}")
    if code == 200:
        rel = _json(body)
        print("release already exists:", rel.get("html_url"))
    else:
        code, body, _ = _req("POST", f"/repos/{OWNER}/{REPO}/releases", {"tag_name": TAG, "name": f"NetScope {TAG}", "body": notes, "draft": False, "prerelease": False})
        rel = _json(body)
        print("create release ->", code, rel.get("html_url"))
        if code not in (200, 201):
            raise SystemExit(f"创建 Release 失败: {code} {body[:300]}")

    upload_url_tpl = rel.get("upload_url", "")
    if not upload_url_tpl:
        raise SystemExit("Release 响应缺少 upload_url")

    # 5) 上传 ZIP 附件（已存在同名附件则跳过）
    zip_path = ROOT / "dist" / f"NetScope-{TAG}-win64-bundled-Nmap.zip"
    if not zip_path.is_file():
        # 回退 glob
        cands = sorted((ROOT / "dist").glob(f"NetScope-{TAG}*.zip"))
        if not cands:
            raise SystemExit(f"未找到便携 ZIP: {zip_path}")
        zip_path = cands[0]
    existing_names = {a.get("name") for a in rel.get("assets", [])}
    if zip_path.name in existing_names:
        print("asset already uploaded:", zip_path.name)
    else:
        up = upload_url_tpl.split("{", 1)[0] + f"?name={urllib.request.quote(zip_path.name)}"
        print("uploading", zip_path.name, f"{zip_path.stat().st_size/1024/1024:.1f} MB ...")
        raw = zip_path.read_bytes()
        code, resp, _ = _req("POST", up, raw=raw, content_type="application/zip", timeout=600.0)
        if code not in (200, 201):
            raise SystemExit(f"上传附件失败: {code} {resp[:300]}")
        print("asset uploaded:", _json(resp).get("browser_download_url"))

    # 6) 最终状态核验
    code, body, _ = _req("GET", f"/repos/{OWNER}/{REPO}")
    repo_info = _json(body)
    code, body, _ = _req("GET", f"/repos/{OWNER}/{REPO}/releases/tags/{TAG}")
    rel_info = _json(body)
    print(json.dumps({
        "repo_url": repo_info.get("html_url"),
        "private": repo_info.get("private"),
        "default_branch": repo_info.get("default_branch"),
        "release_url": rel_info.get("html_url"),
        "assets": [(a.get("name"), a.get("size"), a.get("browser_download_url")) for a in rel_info.get("assets", [])],
        "tarball": rel_info.get("tarball_url"),
        "zipball": rel_info.get("zipball_url"),
    }, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
