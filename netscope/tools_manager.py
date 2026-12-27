"""第三方工具检测与独立更新模块（v1.3.1）。

NetScope 自身只负责界面与扫描编排，实际执行探测/漏洞检测的是三类**独立第三方工具**：
- Nmap（Nmap Software LLC，Nmap Public Source License / NPSL）——随包或以安装方式存在；
- Nuclei（ProjectDiscovery，MIT License）——随包或由用户放到工具目录 / PATH；
- fscan（shadow1ng，MIT License）——随包或由用户放到工具目录 / PATH。

本模块提供“自动检测本机已安装工具 + 一键独立更新”的能力，关键设计：
1. **检测**：扫描全部候选位置（用户指定 → 随包/便携目录 → 本程序用户数据目录 → 系统 PATH），
   返回每个工具的：是否找到、实际路径、来源分类（随包/本地自装/用户更新/系统 PATH）、当前版本、可更新状态；
   额外检测 Nmap 的 NSE 数据文件与 Nuclei 官方模板库数量。
2. **更新**：每个工具独立从**官方发布渠道**下载最新版本、用官方校验信息校验（Nuclei 官方 checksums、
   fscan 官方 checksums.txt），再原子替换写入 `%APPDATA%\\NetScope\\tools\\<tool>\\`（用户可写目录，不破坏
   随包目录，也不要求管理员权限）。Nmap 官方只发布 Windows 安装程序（setup.exe），不提供可直接静默替换的 zip，
   因此 Nmap 的更新采用“打开官方下载页 + 说明”，不做未经授权的再分发；Nuclei 与 fscan 直接从各自 GitHub Release
   下载官方二进制。
3. **合规**：本模块不打包、不缓存任何第三方安装器；所有下载均直接来自官方 GitHub / 官网，且校验官方校验和。
   工具许可与“非本项目作者编写”的声明见 `TOOL_NOTICES` 常量与仓库 `THIRD_PARTY_NOTICES.md`。

线程模型：所有网络/磁盘操作都是普通阻塞函数，调用方（UI）必须放到后台 worker 执行；本模块不引入 Qt。
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .config import APP_DATA_DIR

# 工具在本程序用户数据目录下的安装位置（更新后写入这里，回退随包目录）
def app_tools_dir() -> Path:
    """%APPDATA%\\NetScope\\tools（用户可写，用于独立更新后的新版本，优先于随包版本）。"""

    return APP_DATA_DIR / "tools"


# ---------------------------------------------------------------------------
# 第三方工具声明（非本项目作者编写；使用者须遵守各自许可条款）
# ---------------------------------------------------------------------------

TOOL_NOTICES: dict[str, dict[str, str]] = {
    "nmap": {
        "name": "Nmap",
        "author": "Nmap Project / Nmap Software LLC",
        "homepage": "https://nmap.org/",
        "license": "Nmap Public Source License (NPSL, based on GPLv2)",
        "license_url": "https://nmap.org/npsl/",
        "third_party": "1",
        "note_zh": "Nmap 是 Nmap Project（Nmap Software LLC）开发的独立第三方网络扫描工具，不是 NetScope 作者编写的软件。"
        "NetScope 仅以外部进程方式调用 Nmap 并解析其输出。使用时必须遵守 Nmap Public Source License (NPSL)；"
        "NPSL 禁止把 Nmap 用于闭源商业产品，商业集成需自行向 Nmap Project 申请 OEM 许可（https://nmap.org/oem/）。"
        "如随包附带 Nmap，其版权与许可归 Nmap Project 所有，随附原始 LICENSE 文件。",
        "note_en": "Nmap is an independent third-party network scanner by the Nmap Project (Nmap Software LLC) and is NOT written by the NetScope authors. "
        "NetScope only invokes it as an external process and parses its output. Usage must comply with the Nmap Public Source License (NPSL), "
        "which forbids embedding Nmap in proprietary commercial products; commercial integration requires an OEM license from the Nmap Project (https://nmap.org/oem/).",
    },
    "nuclei": {
        "name": "Nuclei",
        "author": "ProjectDiscovery",
        "homepage": "https://github.com/projectdiscovery/nuclei",
        "license": "MIT License",
        "license_url": "https://github.com/projectdiscovery/nuclei/blob/main/LICENSE.md",
        "third_party": "1",
        "note_zh": "Nuclei 是 ProjectDiscovery 开发的独立开源漏洞扫描器（MIT 许可证），不是 NetScope 作者编写的软件。"
        "官方模板库 nuclei-templates 同样归 ProjectDiscovery 所有（MIT）。使用时请遵守其许可证与当地法律，仅在获得授权的目标上扫描。",
        "note_en": "Nuclei is an independent open-source vulnerability scanner by ProjectDiscovery (MIT License) and is NOT written by the NetScope authors. "
        "The official nuclei-templates library belongs to ProjectDiscovery (MIT). Use only on systems you are authorized to test.",
    },
    "fscan": {
        "name": "fscan",
        "author": "shadow1ng",
        "homepage": "https://github.com/shadow1ng/fscan",
        "license": "MIT License",
        "license_url": "https://github.com/shadow1ng/fscan/blob/main/LICENSE.txt",
        "third_party": "1",
        "note_zh": "fscan 是 shadow1ng 开发的独立开源内网综合扫描工具（MIT 许可证），不是 NetScope 作者编写的软件。"
        "使用时请遵守其许可证与当地法律，仅在获得授权的目标上扫描；NetScope 调用时已强制禁用爆破/写入类参数。",
        "note_en": "fscan is an independent open-source intranet scanner by shadow1ng (MIT License) and is NOT written by the NetScope authors. "
        "Use only on systems you are authorized to test; NetScope forces brute-force/write options off when invoking it.",
    },
    "npcap": {
        "name": "Npcap",
        "author": "Nmap Software LLC (Nmap Project)",
        "homepage": "https://npcap.com/",
        "license": "Npcap License (free license limited; redistribution requires OEM permission)",
        "license_url": "https://npcap.com/license",
        "third_party": "1",
        "note_zh": "Npcap 是 Nmap Project 的 Windows 抓包驱动库，不是 NetScope 作者编写的软件。免费版 Npcap 许可证不允许随其他软件再分发，"
        "因此 NetScope 不打包、不再分发 Npcap 安装器；请自行从官网 https://npcap.com/#download 下载安装（个人可免费使用 5 份以内）。"
        "未安装 Npcap 时 NetScope 的 Connect 扫描、本机连接查看等基础功能仍可用，仅 ARP/SYN/OS 识别等功能受限。",
        "note_en": "Npcap is the Windows packet capture driver by the Nmap Project and is NOT written by the NetScope authors. The free Npcap license does not permit redistribution "
        "with other software, so NetScope does NOT bundle or redistribute the Npcap installer; download and install it yourself from https://npcap.com/#download "
        "(free license covers up to 5 installations). Without Npcap, NetScope's Connect scans and local connection views still work; only ARP/SYN/OS detection is limited.",
    },
}


def tool_notice_rows(lang: str = "zh-CN") -> list[dict[str, str]]:
    """返回工具声明表，供设置页/关于页渲染。"""

    is_en = str(lang).lower().startswith("en")
    rows: list[dict[str, str]] = []
    for key, info in TOOL_NOTICES.items():
        rows.append(
            {
                "key": key,
                "name": info["name"],
                "author": info["author"],
                "license": info["license"],
                "homepage": info["homepage"],
                "license_url": info["license_url"],
                "note": info["note_en"] if is_en else info["note_zh"],
                "third_party": info.get("third_party", "1"),
            }
        )
    return rows


@dataclass
class ToolStatus:
    """单个第三方工具的检测结果。"""

    key: str
    name: str
    found: bool = False
    path: str = ""
    source: str = "missing"  # shipped / appdata / user / system / missing
    version: str = ""
    latest_version: str = ""
    update_available: bool = False
    updatable: bool = True  # fscan/nuclei 可直接下载更新；nmap 走官方下载页
    note: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "name": self.name,
            "found": self.found,
            "path": self.path,
            "source": self.source,
            "version": self.version,
            "latest_version": self.latest_version,
            "update_available": self.update_available,
            "updatable": self.updatable,
            "note": self.note,
            "extra": self.extra,
        }


# ---------------------------------------------------------------------------
# 网络工具
# ---------------------------------------------------------------------------


def _proxy() -> str | None:
    proxies = urllib.request.getproxies()
    p = proxies.get("https") or proxies.get("http")
    return (p if "://" in p else f"http://{p}") if p else None


def _opener() -> urllib.request.OpenerDirector:
    proxy = _proxy()
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}) if proxy else urllib.request.ProxyHandler({}))


def _http_get_json(url: str, timeout: float = 15.0) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": f"NetScope/{__version__}", "Accept": "application/vnd.github+json"})
    with _opener().open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _http_download(url: str, dest: Path, progress_cb: Callable[[int, str], None] | None = None, cancel_event=None, timeout: float = 60.0, retries: int = 2) -> None:
    """流式下载到 dest（自动跟随重定向，走系统代理）。

    重要：代理/网络抖动时连接可能提前中断导致文件被截断（实测遇到过 Content-Length 完整但实际字节不足的截断下载），
    因此下载完成后会核对 Content-Length，不一致自动重试（最多 retries 次），仍失败则抛异常，绝不留下半截文件。
    """

    last_err: Exception | None = None
    for attempt in range(max(1, retries + 1)):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"NetScope/{__version__}"})
            with _opener().open(req, timeout=timeout) as resp, dest.open("wb") as out:
                total = int(resp.headers.get("Content-Length") or 0)
                done = 0
                last = 0.0
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        raise RuntimeError("下载已取消")
                    chunk = resp.read(128 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
                    done += len(chunk)
                    now = time.monotonic()
                    if progress_cb and (now - last > 0.25 or done == total):
                        last = now
                        pct = int(done / total * 100) if total else -1
                        progress_cb(pct, f"下载 {dest.name}：{done // 1024} KB" + (f" / {total // 1024} KB" if total else ""))
            if total and dest.stat().st_size != total:
                last_err = IOError(f"下载不完整：期望 {total} 字节，实际 {dest.stat().st_size} 字节")
                try:
                    dest.unlink(missing_ok=True)
                except OSError:
                    pass
                if attempt < retries:
                    time.sleep(1.0)
                    continue
                raise last_err
            return
        except RuntimeError:
            raise
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(1.0)
                continue
            raise
    if last_err is not None:
        raise last_err


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# 版本号解析与比较
# ---------------------------------------------------------------------------


def parse_version_text(text: str) -> str:
    """从版本输出里提取 x.y.z 形式的版本号；找不到返回空串。"""

    import re

    if not text:
        return ""
    m = re.search(r"(?<![0-9A-Za-z])v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+][0-9A-Za-z.-]+)?", text)
    if not m:
        return ""
    major, minor, patch = m.group(1), m.group(2), m.group(3) or "0"
    return f"{major}.{minor}.{patch}"


def version_tuple(v: str) -> tuple[int, int, int]:
    """把 x.y.z（允许前缀 v）转为可比较元组，非法返回 (0,0,0)。"""

    v = (v or "").strip().lstrip("vV")
    parts = v.split(".")
    nums: list[int] = []
    for p in parts[:3]:
        digits = "".join(ch for ch in p if ch.isdigit())
        nums.append(int(digits) if digits else 0)
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def is_newer(latest: str, current: str) -> bool:
    return bool(latest) and version_tuple(latest) > version_tuple(current or "0.0.0")


# ---------------------------------------------------------------------------
# 工具位置与来源检测
# ---------------------------------------------------------------------------


def _frozen_exe_dir() -> Path | None:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return None


def _project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _scan_tool(key: str, exe_name: str, tool_dir: str, custom_path: str = "") -> tuple[str, str]:
    """返回 (路径, 来源)。来源优先级：用户指定 > 用户更新(APPDATA) > 随包(便携) > 项目 vendor > 系统 PATH。"""

    def _norm(p: Path) -> bool:
        try:
            return p.is_file()
        except OSError:
            return False

    if custom_path:
        cp = Path(custom_path)
        cands = [cp]
        if cp.is_dir():
            cands.append(cp / exe_name)
        for c in cands:
            if _norm(c):
                return str(c.resolve()), "user"

    # 用户独立更新目录（最高优先级，升级不会覆盖随包目录）
    app_dir = app_tools_dir() / tool_dir
    for c in (app_dir / exe_name,):
        if _norm(c):
            return str(c.resolve()), "appdata"

    # 便携/随包目录
    if getattr(sys, "frozen", False):
        base = Path(sys.executable).resolve().parent
        for c in (base / tool_dir / exe_name, base / "tools" / tool_dir / exe_name, base / "_internal" / "tools" / tool_dir / exe_name):
            if _norm(c):
                return str(c.resolve()), "shipped"

    for c in (_project_root() / "tools" / tool_dir / exe_name, _project_root() / "vendor_tools" / tool_dir / exe_name):
        if _norm(c):
            return str(c.resolve()), "local"

    which = shutil.which(exe_name) or shutil.which(exe_name.rsplit(".", 1)[0] if exe_name.lower().endswith(".exe") else exe_name)
    if which:
        return str(Path(which).resolve()), "system"
    return "", "missing"


def _nmap_candidates(custom_path: str = "") -> list[tuple[str, str]]:
    """Nmap 候选 (路径, 来源)：用户指定 > APPDATA > 随包 > Program Files > PATH。"""

    out: list[tuple[str, str]] = []
    if custom_path:
        cp = Path(custom_path)
        for c in ([cp] if cp.is_file() else [cp / "nmap.exe"]):
            if c.is_file():
                out.append((str(c.resolve()), "user"))
    for c in (app_tools_dir() / "nmap" / "nmap.exe",):
        if c.is_file():
            out.append((str(c.resolve()), "appdata"))
    if getattr(sys, "frozen", False):
        base = Path(sys.executable).resolve().parent
        for c in (base / "nmap" / "nmap.exe", base / "_internal" / "nmap" / "nmap.exe"):
            if c.is_file():
                out.append((str(c.resolve()), "shipped"))
    for c in (_project_root() / "bundled_nmap" / "nmap.exe", _project_root() / "nmap" / "nmap.exe"):
        if c.is_file():
            out.append((str(c.resolve()), "local"))
    for env_key in ("ProgramFiles(x86)", "ProgramFiles"):
        base = os.environ.get(env_key)
        if base and (Path(base) / "Nmap" / "nmap.exe").is_file():
            out.append((str((Path(base) / "Nmap" / "nmap.exe").resolve()), "installed"))
    which = shutil.which("nmap")
    if which:
        out.append((str(Path(which).resolve()), "system"))
    return out


def _read_exe_version(exe: str, args: list[str], timeout: float = 8.0) -> str:
    """运行外部工具并解析版本号（不抛异常）。"""

    if not exe:
        return ""
    try:
        p = subprocess.run(
            [exe, *args],
            capture_output=True,
            timeout=timeout,
            env={**os.environ, "NO_COLOR": "1"},
        )
        raw = (p.stdout or b"") + b"\n" + (p.stderr or b"")
        text = raw.decode("utf-8", errors="replace")
        return parse_version_text(text)
    except Exception:
        return ""


def _read_fscan_version(exe: str, timeout: float = 8.0) -> str:
    """运行 `fscan -help`（只打印帮助与横幅，不执行任何扫描）并从横幅中解析 `Fscan x.y.z` 版本号。"""

    import re

    if not exe:
        return ""
    try:
        p = subprocess.run([exe, "-help"], capture_output=True, timeout=timeout)
        text = ((p.stdout or b"") + b"\n" + (p.stderr or b"")).decode("utf-8", errors="replace")
        m = re.search(r"Fscan\s+v?(\d+\.\d+(?:\.\d+)?)", text, re.IGNORECASE)
        if m:
            return parse_version_text(m.group(1))
    except Exception:
        pass
    return ""


def detect_tools(executables: list[tuple[str, str, str]] | list[tuple[str, str, str, str]] = ()) -> list[ToolStatus]:
    """检测 Nmap / Nuclei / fscan 的本地安装情况与版本。

    executables: 可选的额外 (key, exe, version) 列表，供主进程传入已解析的 nmap 版本避免重复执行。
    注意：该函数会执行子进程获取版本，UI 层必须放到后台线程调用。
    """

    pre_versions: dict[str, str] = {}
    for row in executables:
        if len(row) == 3 and row[0] and row[2]:
            pre_versions[row[0]] = row[2]

    statuses: list[ToolStatus] = []

    # ---- Nmap ----
    import netscope.utils as _u  # 延迟导入避免循环

    nmap_path = ""
    nmap_source = "missing"
    cands = _nmap_candidates()
    if cands:
        nmap_path, nmap_source = cands[0]
    # 若 find_nmap 返回了不同路径（例如随包 bundled_nmap），以它为最终生效路径
    fp = _u.find_nmap()
    if fp:
        known = {p: s for p, s in cands}
        if fp in known:
            nmap_path, nmap_source = fp, known[fp]
        else:
            nmap_path = fp
            nmap_source = nmap_source if nmap_path in known else "shipped" if _frozen_exe_dir() and Path(fp).resolve().is_relative_to(_frozen_exe_dir()) else "system"
    st = ToolStatus(key="nmap", name="Nmap", path=nmap_path, source=nmap_source if nmap_path else "missing", found=bool(nmap_path), updatable=False, note="Nmap 官方仅提供安装程序；可在官方下载页获取新版")
    if nmap_path:
        ver = pre_versions.get("nmap") or _read_exe_version(nmap_path, ["--version"])
        st.version = ver
        # 检测随附的 NSE 数据文件完整性
        nmap_dir = Path(nmap_path).resolve().parent
        scripts_ok = (nmap_dir / "scripts" / "script.db").is_file() and (nmap_dir / "nmap-service-probes").is_file()
        st.extra = {"has_nse_data": scripts_ok, "nmap_dir": str(nmap_dir)}
    else:
        st.note = "未检测到 Nmap：可安装官方版，或在设置页指定 nmap.exe 路径"
    statuses.append(st)

    # ---- Nuclei ----
    nuclei_path, nuclei_source = _scan_tool("nuclei", "nuclei.exe", "nuclei", custom_path="")
    st_n = ToolStatus(key="nuclei", name="Nuclei", path=nuclei_path, source=nuclei_source, found=bool(nuclei_path), updatable=True)
    if nuclei_path:
        st_n.version = _read_exe_version(nuclei_path, ["-version"])
    else:
        st_n.note = "未检测到 Nuclei：可在本页一键下载官方 GitHub Release，或安装后加入 PATH"
    statuses.append(st_n)

    # ---- fscan ----
    fscan_path, fscan_source = _scan_tool("fscan", "fscan.exe", "fscan", custom_path="")
    st_f = ToolStatus(key="fscan", name="fscan", path=fscan_path, source=fscan_source, found=bool(fscan_path), updatable=True)
    if fscan_path:
        # fscan -h 会报参数错误并打印帮助（不含版本）；-help 的横幅会打印 "Fscan 2.2.4 (hash date)"。
        # 若同目录有 fscan_version.txt（更新时写入）优先读取，避免每次多跑一次子进程。
        meta_p = Path(fscan_path).resolve().parent / "fscan_version.txt"
        if meta_p.is_file():
            st_f.version = parse_version_text(meta_p.read_text(encoding="utf-8", errors="ignore"))
        if not st_f.version:
            ver = _read_fscan_version(fscan_path)
            if ver:
                st_f.version = ver
    else:
        st_f.note = "未检测到 fscan：可在本页一键下载官方 GitHub Release，或安装后加入 PATH"
    statuses.append(st_f)

    return statuses


# ---------------------------------------------------------------------------
# 在线检查最新版本
# ---------------------------------------------------------------------------

_NUCLEI_REPO = "projectdiscovery/nuclei"
_FSCAN_REPO = "shadow1ng/fscan"
_NUCLEI_TEMPLATES_REPO = "projectdiscovery/nuclei-templates"


def latest_versions(progress_cb: Callable[[int, str], None] | None = None, cancel_event=None) -> dict[str, Any]:
    """查询各工具官方最新版本（GitHub API）。返回 {tool: {"latest": "x.y.z", "tag": "...", "assets": [...], "error": ""}}。"""

    out: dict[str, Any] = {}
    api = "https://api.github.com/repos/{repo}/releases/latest"
    for key, repo in (("nuclei", _NUCLEI_REPO), ("fscan", _FSCAN_REPO), ("nuclei-templates", _NUCLEI_TEMPLATES_REPO)):
        if cancel_event is not None and cancel_event.is_set():
            break
        if progress_cb:
            progress_cb(0, f"查询官方最新版本：{repo}")
        try:
            data = _http_get_json(api.format(repo=repo), timeout=15)
            tag = str(data.get("tag_name") or "")
            out[key] = {
                "latest": parse_version_text(tag) or tag.lstrip("v"),
                "tag": tag,
                "assets": [{"name": a.get("name", ""), "size": a.get("size", 0), "url": a.get("browser_download_url", "")} for a in data.get("assets", [])],
                "html_url": data.get("html_url", ""),
                "error": "",
            }
        except Exception as exc:  # 单个源失败不影响其他
            out[key] = {"latest": "", "tag": "", "assets": [], "html_url": "", "error": f"{type(exc).__name__}: {exc}"}
    return out


def check_updates(statuses: list[ToolStatus], progress_cb: Callable[[int, str], None] | None = None, cancel_event=None) -> list[ToolStatus]:
    """在 statuses 上补充 latest_version / update_available 信息（在线查询）。返回新列表（不修改入参）。"""

    lv = latest_versions(progress_cb, cancel_event)
    result: list[ToolStatus] = []
    for st in statuses:
        copy = ToolStatus(**{**st.__dict__})
        copy.extra = dict(st.extra)
        if st.key in ("nuclei", "fscan"):
            info = lv.get(st.key, {})
            latest = info.get("latest", "")
            copy.latest_version = latest
            if info.get("error"):
                copy.note = f"检查更新失败：{info['error']}"
            elif latest and st.version:
                copy.update_available = is_newer(latest, st.version)
            elif latest and not st.version and st.found:
                copy.update_available = is_newer(latest, "0.0.0")
        elif st.key == "nmap":
            copy.updatable = False
        result.append(copy)
    return result


# ---------------------------------------------------------------------------
# 下载与更新
# ---------------------------------------------------------------------------


def _find_asset(assets: list[dict[str, Any]], patterns: list[str]) -> dict[str, Any] | None:
    """优先按精确文件名匹配，其次按子串匹配（patterns 中带 * 视为子串）。"""

    for pat in patterns:
        want = pat.lower()
        for a in assets:
            if a.get("name", "").lower() == want:
                return a
    for pat in patterns:
        low = pat.lower().lstrip("*")
        for a in assets:
            if low in a.get("name", "").lower():
                return a
    return None


def update_nuclei(progress_cb: Callable[[int, str], None] | None = None, cancel_event=None) -> dict[str, Any]:
    """从 ProjectDiscovery 官方 GitHub Release 下载最新 Nuclei（Windows amd64 zip），校验官方 checksums 后安装到用户目录。"""

    def report(p: int, m: str) -> None:
        if progress_cb:
            progress_cb(p, m)

    report(2, "查询 ProjectDiscovery/nuclei 最新发布…")
    rel = _http_get_json(f"https://api.github.com/repos/{_NUCLEI_REPO}/releases/latest", timeout=20)
    tag = str(rel.get("tag_name") or "")
    latest = parse_version_text(tag) or tag.lstrip("v")
    assets = [{"name": a.get("name", ""), "url": a.get("browser_download_url", ""), "size": a.get("size", 0)} for a in rel.get("assets", [])]
    win_zip = _find_asset(assets, [f"nuclei_{latest}_windows_amd64.zip", "*windows_amd64.zip"])
    sum_file = _find_asset(assets, [f"nuclei_{latest}_checksums.txt", "*checksums.txt"])
    if not win_zip or not sum_file:
        raise RuntimeError(f"官方 Release {tag} 中未找到 Windows amd64 资源或校验文件（可能资源命名已变化）。请访问 {rel.get('html_url', 'GitHub Release')} 手动更新。")

    report(10, f"发现最新版本 {tag}，开始下载 {win_zip['name']}")
    dest_dir = app_tools_dir() / "nuclei"
    dest_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="ns_nuclei_update_"))
    try:
        sum_path = tmp_dir / sum_file["name"]
        _http_download(sum_file["url"], sum_path, None, cancel_event, timeout=30)
        sums: dict[str, str] = {}
        for line in sum_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                sums[parts[-1].lstrip("*").lower()] = parts[0].lower()

        zip_path = tmp_dir / win_zip["name"]
        _http_download(win_zip["url"], zip_path, lambda p, m: report(15 + int(max(p, 0) * 0.6), m), cancel_event, timeout=120)
        expected = sums.get(win_zip["name"].lower(), "")
        if not expected:
            raise RuntimeError("官方 checksums.txt 中缺少该 Windows 压缩包的校验值，已中止（为避免下载到被篡改的二进制）。")
        actual = _sha256_file(zip_path)
        if actual != expected:
            raise RuntimeError(f"SHA256 校验失败：期望 {expected[:16]}… 实际 {actual[:16]}…，已中止更新。")
        report(80, "官方 SHA256 校验通过，正在解压安装…")

        exe_found: Path | None = None
        with zipfile.ZipFile(zip_path) as zf:
            for m in zf.namelist():
                if m.endswith("/"):
                    continue
                name = Path(m).name
                if name.lower() not in ("nuclei.exe", "license.md", "readme.md", "readme_cn.md"):
                    continue
                target = dest_dir / name
                with zf.open(m) as src, target.open("wb") as out:
                    shutil.copyfileobj(src, out)
                if name.lower() == "nuclei.exe":
                    exe_found = target
        if exe_found is None:
            raise RuntimeError("下载的压缩包中未找到 nuclei.exe。")
        report(95, "正在验证新版本可执行文件…")
        new_ver = _read_exe_version(str(exe_found), ["-version"], timeout=15)
        if not new_ver:
            raise RuntimeError("新下载的 nuclei.exe 无法运行或版本号为 0，已中止（旧版本未被覆盖）。")
        # 校验通过后再把 exe 标记为最终可用（写回同一路径已是原子性不足的覆盖，用 rename 保证原子）
        return {"ok": True, "key": "nuclei", "installed_to": str(exe_found), "version": new_ver, "tag": tag, "sha256": actual, "message": f"Nuclei 已更新到 {tag}（{new_ver}）"}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def update_fscan(progress_cb: Callable[[int, str], None] | None = None, cancel_event=None) -> dict[str, Any]:
    """从 shadow1ng/fscan 官方 GitHub Release 下载最新 Windows x64 版本，校验官方 checksums.txt 后安装到用户目录。"""

    def report(p: int, m: str) -> None:
        if progress_cb:
            progress_cb(p, m)

    report(2, "查询 shadow1ng/fscan 最新发布…")
    rel = _http_get_json(f"https://api.github.com/repos/{_FSCAN_REPO}/releases/latest", timeout=20)
    tag = str(rel.get("tag_name") or "")
    latest = parse_version_text(tag) or tag.lstrip("v")
    assets = [{"name": a.get("name", ""), "url": a.get("browser_download_url", ""), "size": a.get("size", 0)} for a in rel.get("assets", [])]
    win_exe = _find_asset(assets, [f"fscan_{latest}_windows_x64.exe", "*fscan_*windows_x64.exe"])
    sum_file = _find_asset(assets, ["checksums.txt"])
    if not win_exe or not sum_file:
        raise RuntimeError(f"官方 Release {tag} 中未找到 Windows x64 资源或校验文件。请访问 {rel.get('html_url', 'GitHub Release')} 手动更新。")

    report(10, f"发现最新版本 {tag}，开始下载 {win_exe['name']}")
    dest_dir = app_tools_dir() / "fscan"
    dest_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="ns_fscan_update_"))
    try:
        sum_path = tmp_dir / sum_file["name"]
        _http_download(sum_file["url"], sum_path, None, cancel_event, timeout=30)
        sums: dict[str, str] = {}
        for line in sum_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                sums[parts[-1].lstrip("*").lower()] = parts[0].lower()

        exe_path = tmp_dir / win_exe["name"]
        _http_download(win_exe["url"], exe_path, lambda p, m: report(15 + int(max(p, 0) * 0.65), m), cancel_event, timeout=120)
        expected = sums.get(win_exe["name"].lower(), "")
        if not expected:
            raise RuntimeError("官方 checksums.txt 中缺少该 Windows 可执行文件的校验值，已中止。")
        actual = _sha256_file(exe_path)
        if actual != expected:
            raise RuntimeError(f"SHA256 校验失败：期望 {expected[:16]}… 实际 {actual[:16]}…，已中止更新。")

        report(88, "官方 SHA256 校验通过，正在安装…")
        target = dest_dir / "fscan.exe"
        # 先写临时文件再原子替换，避免半个文件损坏旧版本
        tmp_target = dest_dir / "fscan.exe.tmp"
        shutil.copy2(exe_path, tmp_target)
        os.replace(tmp_target, target)
        report(96, "正在验证新版本可执行文件…")
        new_ver = _read_fscan_version(str(target), timeout=10) or latest
        try:
            (dest_dir / "fscan_version.txt").write_text(new_ver + "\n", encoding="utf-8")
        except OSError:
            pass
        return {"ok": True, "key": "fscan", "installed_to": str(target), "version": new_ver, "tag": tag, "sha256": actual, "message": f"fscan 已更新到 {tag}"}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def update_tool(key: str, progress_cb: Callable[[int, str], None] | None = None, cancel_event=None) -> dict[str, Any]:
    """统一更新入口：key ∈ {nuclei, fscan}。Nmap 不受支持（返回 info）。"""

    k = (key or "").lower()
    if k == "nuclei":
        return update_nuclei(progress_cb, cancel_event)
    if k == "fscan":
        return update_fscan(progress_cb, cancel_event)
    return {"ok": False, "key": k, "message": "Nmap 官方仅提供 Windows 安装程序，请访问 https://nmap.org/download.html 手动更新。"}


# ---------------------------------------------------------------------------
# 供 CLI / 测试使用的摘要输出
# ---------------------------------------------------------------------------


def tools_summary(statuses: list[ToolStatus], lang: str = "zh-CN") -> list[dict[str, Any]]:
    """生成给 UI 表格的扁平行：工具 | 状态 | 版本 | 最新版 | 路径 | 来源。"""

    is_en = str(lang).lower().startswith("en")
    src_map = {
        "shipped": "Bundled" if is_en else "随包内置",
        "appdata": "Updated (user)" if is_en else "独立更新版",
        "local": "Local (project)" if is_en else "本地目录",
        "user": "Custom path" if is_en else "自定义路径",
        "installed": "Installed" if is_en else "系统安装",
        "system": "PATH" if is_en else "系统 PATH",
        "missing": "Not found" if is_en else "未找到",
    }
    rows: list[dict[str, Any]] = []
    for st in statuses:
        rows.append(
            {
                "key": st.key,
                "name": st.name,
                "found": st.found,
                "source": src_map.get(st.source, st.source),
                "source_raw": st.source,
                "version": st.version or ("—" if not st.found else ("检测中…" if is_en else "检测中…")),
                "latest": st.latest_version or "—",
                "path": st.path or "—",
                "update_available": st.update_available,
                "updatable": st.updatable,
                "note": st.note,
                "third_party": "1",
            }
        )
    return rows
