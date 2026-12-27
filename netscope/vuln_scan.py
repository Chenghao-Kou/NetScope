"""多引擎漏洞扫描编排器与跨工具风险归并核心。

并行执行的引擎（各自独立容错，单个引擎失败不影响其他引擎继续）：
- Nmap 安全 NSE：筛选 vuln 且不含 dos/exploit/intrusive/fuzzer/brute/external 类别的脚本，排除慢脚本，12 台一批边扫边解析；
- 原生基线（vuln_native.audit_host_ports）：未授权、TLS、HTTP 安全头审计；
- Nuclei（外部 nuclei.exe）：-jsonl 流式 JSON 输出，-duc 禁更新、-ni 默认禁外带，模板按需从随包压缩包自动解压；
- fscan（外部 fscan.exe）：强制 -nobr -noredis，硬拦截写入/凭据/持久化参数，隔离临时目录输出 JSON；
- OpenVAS（GMP 远程扫描或 XML 导入）与可选 vulners 在线关联（默认关闭，外发版本需显式确认）。

跨工具合并：以 (host, port, protocol, canonical) 聚合，合并各工具证据与工具列表（>=2 工具标记 cross_validated），
同时把扫描中富化的端口/主机信息通过 host_enrich_cb 回流给资产库与情报池。
"""

from __future__ import annotations

import concurrent.futures as futures
import copy
import datetime as dt
import hashlib
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from .config import APP_DATA_DIR, CACHE_DIR, HISTORY_DIR, ensure_dirs
from .models import Finding, HostInfo, NmapReport, PortInfo, SEVERITY_ORDER, compute_canonical, normalize_severity
from .nmap_parse import parse_nmap_xml
from .nmap_runner import load_nse_catalog
from .openvas_client import OpenVasConnectionParams, parse_gvm_report_xml, run_gvm_remote_scan
from .ports import SERVICE_DB, scan_tcp_ports
from .utils import CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, decode_console, split_extra_args, terminate_process_tree
from .vuln_native import audit_host_ports

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
SAFE_NSE_EXCLUDE_CATEGORIES = {"dos", "exploit", "intrusive", "fuzzer", "brute", "external"}
# 即使官方标了 safe/vuln，部分脚本会大量握手或占慢连接；默认精选集排除，完整安全集(full=True)才放开
ALWAYS_EXCLUDE_NSE = {"http-slowloris-check", "vulners"}
CURATED_EXCLUDE_NSE = {"http-slowloris-check", "vulners", "tls-ticketbleed", "http-jsonp-detection"}

NSE_VULN_TITLES = {
    "smb-vuln-ms17-010": "MS17-010 SMBv1 远程代码执行漏洞（永恒之蓝相关）",
    "ssl-heartbleed": "OpenSSL Heartbleed 心脏滴血内存泄露漏洞",
    "ssl-poodle": "SSLv3 POODLE 协议降级攻击漏洞",
    "ssl-ccs-injection": "OpenSSL CCS 注入漏洞 (CVE-2014-0224)",
    "smb-double-pulsar-backdoor": "检测到 DoublePulsar 后门植入痕迹",
    "realvnc-auth-bypass": "RealVNC 认证绕过漏洞",
    "netbus-auth-bypass": "NetBus 认证绕过漏洞",
    "http-aspnet-debug": "ASP.NET Debug 模式调试开启风险",
    "http-cookie-flags": "HTTP Cookie 缺少安全属性",
    "http-trace": "HTTP TRACE 方法启用",
    "http-git": "敏感 .git 版本库目录暴露风险",
    "rsa-vuln-roca": "RSA Return of Coppersmith Attack (ROCA) 弱密钥漏洞",
    "ssl-dh-params": "TLS 弱 Diffie-Hellman 参数风险",
    "ssh-vuln-cve2016-0777": "OpenSSH 漫游信息泄露漏洞",
}

NSE_DEFAULT_SEVERITY = {
    "smb-vuln-ms17-010": "critical",
    "smb-double-pulsar-backdoor": "critical",
    "ssl-heartbleed": "high",
    "realvnc-auth-bypass": "high",
    "netbus-auth-bypass": "high",
    "tls-ticketbleed": "medium",
}


# ---------------- 外部可执行程序与模板定位 ----------------

def _project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _find_bundled_tool(exe_name: str, tool_dir: str, custom_path: str = "") -> str:
    """在已知本机/随包候选路径中查找外部工具；**只有本地候选全部未命中时才查询 PATH**。

    性能原因（v1.2.1）：`shutil.which()` 每次会遍历整个 PATH（实测 40ms+），旧实现即使随包目录第一个就命中
    也先执行了 which 导致页面构造/刷新时无谓耗时 160ms+。现在本地命中即返回，PATH 仅作为最后回退。
    """

    local: list[Path] = []
    if custom_path:
        local.append(Path(custom_path))
    # 用户通过“工具管理/一键更新”安装的新版本优先于随包版本，保证更新后立即生效
    local.append(APP_DATA_DIR / "tools" / tool_dir / exe_name)
    if getattr(sys, "frozen", False):
        local.append(Path(sys.executable).resolve().parent / "tools" / tool_dir / exe_name)
    local.append(_project_root() / "tools" / tool_dir / exe_name)
    local.append(_project_root() / "vendor_tools" / tool_dir / exe_name)
    for p in local:
        try:
            if p.is_file():
                return str(p.resolve())
        except OSError:
            continue
    which = shutil.which(exe_name) or shutil.which(exe_name.rsplit(".", 1)[0] if exe_name.lower().endswith(".exe") else exe_name)
    if which:
        return str(Path(which).resolve())
    return ""


def find_nuclei(custom_path: str = "") -> str:
    return _find_bundled_tool("nuclei.exe", "nuclei", custom_path)


def find_fscan(custom_path: str = "") -> str:
    return _find_bundled_tool("fscan.exe", "fscan", custom_path)


def default_templates_dir() -> Path:
    return APP_DATA_DIR / "tools" / "nuclei-templates"


def _count_yaml(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    try:
        return sum(1 for _ in directory.rglob("*.yaml"))
    except OSError:
        return 0


def get_nuclei_templates_status() -> tuple[str, int]:
    d = default_templates_dir()
    return str(d), _count_yaml(d)


def find_bundled_templates_zip() -> Path | None:
    candidates: list[Path] = []
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / "tools" / "nuclei" / "nuclei-templates.zip")
    candidates.append(_project_root() / "vendor_tools" / "nuclei" / "nuclei-templates.zip")
    candidates.append(APP_DATA_DIR / "tools" / "nuclei-templates.zip")
    for p in candidates:
        if p.is_file():
            return p
    return None


def ensure_nuclei_templates(
    progress_cb=None,
    cancel_event: threading.Event | None = None,
    force_online: bool = False,
) -> tuple[str, int]:
    """优先使用已解压模板库；缺失时解压随包压缩模板包；也可在线从官方拉取最新版。"""
    cancel_event = cancel_event or threading.Event()
    target = default_templates_dir()
    existing = _count_yaml(target)
    if not force_online and existing >= 500:
        return str(target), existing

    if not force_online:
        zpath = find_bundled_templates_zip()
        if zpath is not None:
            target.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zpath) as zf:
                members = [m for m in zf.namelist() if not m.endswith("/")]
                total = len(members)
                done = 0
                for m in members:
                    if cancel_event.is_set():
                        raise RuntimeError("模板解压已被用户取消。")
                    parts = Path(m).parts
                    if ".." in parts or Path(m).is_absolute():
                        continue
                    dest = target / m
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(m) as src, dest.open("wb") as out:
                        shutil.copyfileobj(src, out)
                    done += 1
                    if progress_cb and (done % 400 == 0 or done == total):
                        progress_cb(min(85, int(done / max(1, total) * 85)), f"正在解压随包 Nuclei 模板库（首次初始化，仅一次）：{done}/{total}")
            count = _count_yaml(target)
            if count >= 500:
                return str(target), count

    # 在线获取官方最新 nuclei-templates Release
    return _download_official_templates(target, progress_cb, cancel_event)


def _proxy_url() -> str | None:
    proxies = urllib.request.getproxies()
    p = proxies.get("https") or proxies.get("http")
    return (p if "://" in p else f"http://{p}") if p else None


def _download_official_templates(target: Path, progress_cb=None, cancel_event=None) -> tuple[str, int]:
    proxy = _proxy_url()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}) if proxy else urllib.request.ProxyHandler({}))
    hdr = {"User-Agent": f"NetScope/{__version__}"}
    tag = "v10.5.4"
    try:
        if progress_cb:
            progress_cb(5, "正在查询 ProjectDiscovery 官方 nuclei-templates 最新发布版本…")
        req = urllib.request.Request("https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest", headers=hdr)
        data = json.loads(opener.open(req, timeout=30).read().decode("utf-8"))
        tag = data.get("tag_name") or tag
    except Exception:
        pass

    url = f"https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/tags/{tag}"
    ensure_dirs()
    tmp_zip = CACHE_DIR / f"nuclei-templates-{tag}.zip"
    tmp_zip.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers=hdr)
    with opener.open(req, timeout=90) as resp, tmp_zip.open("wb") as out:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError("在线模板下载已取消。")
            b = resp.read(256 * 1024)
            if not b:
                break
            out.write(b)
            if progress_cb:
                progress_cb(30, f"正在下载官方 nuclei-templates {tag}…（{tmp_zip.stat().st_size / 1024 / 1024:.1f} MB）")

    try:
        target.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(tmp_zip) as zf:
            members = [m for m in zf.namelist() if not m.endswith("/")]
            prefix = members[0].split("/")[0] + "/" if members else ""
            total = len(members)
            done = 0
            for m in members:
                if cancel_event is not None and cancel_event.is_set():
                    raise RuntimeError("模板解压已取消。")
                rel = m[len(prefix) :] if m.startswith(prefix) else m
                if not rel or ".." in Path(rel).parts:
                    continue
                dest = target / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(m) as src, dest.open("wb") as out:
                    shutil.copyfileobj(src, out)
                done += 1
                if progress_cb and (done % 500 == 0 or done == total):
                    progress_cb(30 + int(done / max(1, total) * 70), f"正在解压官方模板 {done}/{total}…")
    finally:
        try:
            tmp_zip.unlink(missing_ok=True)
        except OSError:
            pass

    count = _count_yaml(target)
    if count < 500:
        raise RuntimeError(f"模板库校验失败（仅有 {count} 个模板）。")
    if progress_cb:
        progress_cb(100, f"官方模板库就绪：{tag}，共 {count:,} 个模板。")
    return str(target), count


# ---------------- NSE 脚本集与结果提取 ----------------

def get_safe_nse_vuln_scripts(nmap_path: str, full: bool = False) -> list[str]:
    """筛选可离线安全执行的 Nmap 漏洞脚本名列表。

    硬约束：必须属于 vuln 类别，且与 dos/exploit/intrusive/fuzzer/brute/external 零交集（external 会把内网版本号发外网）；
    full=False（默认精选）额外剔除 ticketbleed、jsonp 等握手量大或探测慢的脚本。
    """
    cat = load_nse_catalog(nmap_path)
    result = []
    for s in cat:
        cats = set(s.categories)
        if "vuln" not in cats:
            continue
        if cats & SAFE_NSE_EXCLUDE_CATEGORIES:
            continue
        if (s.id in ALWAYS_EXCLUDE_NSE) or (not full and s.id in CURATED_EXCLUDE_NSE):
            continue
        if not full and s.id in ("http-frontpage-login", "wdb-version"):
            continue
        result.append(s.id)
    return sorted(set(result))


def _cves_in(text: str) -> list[str]:
    return sorted({m.upper() for m in CVE_RE.findall(text or "")})


def _parse_cvss(text: str) -> float | None:
    for pat in (r"CVSS[:：]?\s*(10(?:\.0)?|[0-9](?:\.\d)?)\b", r"\bCVSSv\d(?:\.\d)?[^\n]{0,20}?\b(10(?:\.0)?|[0-9](?:\.\d)?)\b"):
        m = re.search(pat, text or "", re.I)
        if m:
            try:
                v = float(m.group(1))
                if 0 <= v <= 10:
                    return v
            except ValueError:
                pass
    return None


def extract_nse_findings_from_report(report: NmapReport, tool_label: str = "Nmap NSE") -> list[Finding]:
    out: list[Finding] = []

    for h in report.hosts:
        script_items: list[tuple[int, PortInfo | None, str, str]] = []
        for p in h.ports:
            for sid, stext in p.scripts.items():
                script_items.append((p.port, p, sid, stext))
        for sid, stext in h.scripts.items():
            script_items.append((0, None, sid, stext))

        for port, pinfo, sid, stext in script_items:
            text = (stext or "").strip()
            if not text:
                continue
            low = text.lower()
            u = text.upper()

            # 特殊基线类脚本单独提取（与原生审计交叉验证）
            if sid == "ftp-anon":
                if ("allowed" in low or "anonymous ftp login" in low) and "not allowed" not in low and "disabled" not in low:
                    out.append(Finding(
                        host=h.ip, port=port or 21, title="FTP 允许匿名登录访问", severity="medium",
                        canonical="ftp:anonymous-login", rule_id="ftp-anon",
                        tools=[tool_label], tool_evidence={tool_label: text[:2000]},
                        description="Nmap ftp-anon 脚本确认服务器允许 anonymous 匿名账户登录。",
                        remediation="禁用匿名 FTP 账户或限制匿名目录只读权限，建议改用 SFTP/FTPS。",
                        confidence="确认（NSE ftp-anon）", service="ftp",
                    ))
                continue
            if sid == "http-methods":
                methods_m = re.search(r"Supported Methods:\s*([^\n]+)", text)
                methods_txt = methods_m.group(1) if methods_m else text
                if re.search(r"\bTRACE\b", methods_txt, re.I):
                    out.append(Finding(
                        host=h.ip, port=port or 80, title="HTTP TRACE 方法在允许列表中", severity="low",
                        canonical="http:trace-method", rule_id="http-methods",
                        service=pinfo.service if pinfo else "http",
                        tools=[tool_label], tool_evidence={tool_label: text[:1500]},
                        description="Nmap http-methods 报告的允许方法列表中包含 TRACE。若与原生 TRACE 回显测试同时命中，说明已确认启用。",
                        remediation="在 Web 服务器配置中禁用 TRACE/TRACK 方法。",
                        confidence="较高（NSE 方法声明）",
                    ))
                continue
            if sid in ("smb-os-discovery", "nbstat", "http-title", "http-headers"):
                continue

            # 判断 Nmap vuln 类脚本是否判定为存在漏洞
            is_vuln = (
                ("STATE: VULNERABLE" in u and "NOT VULNERABLE" not in u)
                or ("VULNERABLE:" in u and "NOT VULNERABLE" not in u)
                or ("LIKELY VULNERABLE" in u and "NOT LIKELY" not in u)
            )
            if not is_vuln:
                continue

            cves = _cves_in(text)
            cvss = _parse_cvss(text)
            title = NSE_VULN_TITLES.get(sid, "")
            if not title:
                if cves:
                    title = f"{cves[0]} 漏洞（{sid}）"
                else:
                    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and "vulnerable" not in ln.lower()]
                    first_extra = lines[0][:90] if lines else ""
                    title = f"{sid} 检测到风险" + (f"：{first_extra}" if first_extra else "")
            sev = normalize_severity(cvss) if cvss is not None else NSE_DEFAULT_SEVERITY.get(sid, "medium")
            canonical = compute_canonical(tool_label, sid, title, cves)
            out.append(Finding(
                host=h.ip, port=port, protocol=pinfo.protocol if pinfo else "tcp",
                title=title, severity=sev, canonical=canonical, rule_id=sid,
                cvss=cvss, service=pinfo.service if pinfo else "", cve_ids=cves,
                tools=[tool_label], tool_evidence={tool_label: f"[NSE: {sid}]\n{text[:3500]}"},
                description=text[:1800],
                remediation=f"请根据 NSE 脚本 {sid} 输出的详情升级受影响组件到官方修复版本，或参考其中的 CVE / 厂商公告缓解措施。",
                confidence="确认（NSE 特征验证）" if sid in ("ssl-heartbleed", "smb-vuln-ms17-010") else "较高（NSE 检测）",
            ))
    return out


def extract_vulners_candidates(report: NmapReport) -> list[Finding]:
    """解析在线 vulners 脚本的按端口 CVE 列表，合并为一条版本候选提示避免刷屏。"""
    out: list[Finding] = []
    for h in report.hosts:
        for p in h.ports:
            txt = p.scripts.get("vulners", "")
            if not txt.strip():
                continue
            cves = _cves_in(txt)
            if not cves:
                continue
            cvss_vals = [float(x) for x in re.findall(r"(?<!\d)(10(?:\.0)?|[0-9](?:\.\d))\s+(?:https?://|https?)", txt)]
            cvss_vals = [v for v in cvss_vals if v <= 10]
            max_cvss = max(cvss_vals) if cvss_vals else None
            sev = normalize_severity(max_cvss) if max_cvss else "medium"
            lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
            out.append(Finding(
                host=h.ip, port=p.port, title=f"Vulners 版本关联提示：该端口服务关联 {len(cves)} 个潜在 CVE",
                severity=sev, canonical=f"vulners:{h.ip}:{p.port}", rule_id="vulners",
                cvss=max_cvss, service=p.service, cve_ids=cves[:40],
                tools=["Vulners 在线库"], tool_evidence={"Vulners 在线库": "\n".join(lines[:40])[:4500]},
                description="本结果来自 vulners.com 根据 Nmap 识别到的服务版本号/CPE 关联的公开漏洞列表。版本区间匹配可能包含误报（例如 Linux 发行版 backport 已修复补丁但版本号未变），应结合主动验证结果或人工复核确认。",
                remediation="核对顶部列出的高 CVSS CVE 是否适用于当前精确发行版与补丁级别；优先修复同时被主动检测工具确认的问题。",
                confidence="版本推测（需复核）",
                references=["https://vulners.com/"],
            ))
    return out


# ---------------- fscan 安全封装与解析 ----------------

FSCAN_LOCKED_FLAGS = {"-nobr", "-noredis", "-h", "-hf", "-o", "-f", "-gt", "-t", "-time", "-wt", "-no"}
FSCAN_FORBIDDEN_FLAGS = {
    "-rf", "-rs", "-rwc", "-rwf", "-rwp", "-rsh", "-local", "-win-pe", "-persistence-file", "-sc",
    "-fsh-port", "-start-socks5", "-keylog-output", "-download-url", "-download-path", "-sshkey",
    "-pwdf", "-userf", "-upf", "-hash", "-hashf", "-user", "-pwd", "-debug", "-full", "-cookie", "-pwda", "-usera",
}


def build_fscan_args(
    fscan_exe: str,
    target_spec: str,
    ports_spec: str,
    json_out_path: str,
    profile: str = "safe_poc",
    threads: int = 100,
    global_timeout_sec: int = 180,
    rate_per_min: int = 0,
    extra_args: str = "",
) -> list[str]:
    """构建安全约束下的 fscan 参数：强制禁爆破与禁 Redis 利用，拦截写入/持久化/凭据参数。"""
    target = target_spec.strip()
    if not target or "\n" in target:
        raise ValueError("fscan 目标不能为空且不能包含换行（多个 IP 请用空格分隔，或直接输入 CIDR/范围）。")

    extra = split_extra_args(extra_args)
    for tok in extra:
        base = tok.split("=", 1)[0].lower()
        if base in FSCAN_LOCKED_FLAGS:
            raise ValueError(f"参数 {base} 属于安全锁或界面托管参数，不能由附加参数覆盖（-nobr 与 -noredis 始终强制开启保护）。")
        if base in FSCAN_FORBIDDEN_FLAGS or any(base.startswith(x) for x in ("-rf", "-rw", "-rs", "-rsh", "-local", "-persist")):
            raise ValueError(f"为安全合规考虑，漏洞扫描封装禁止传入写入/持久化/凭据/键盘记录类参数：{base}")

    args = [
        fscan_exe, "-h", target,
        "-nobr", "-noredis", "-nocolor", "-nopg",
        "-t", str(max(10, min(int(threads), 600))),
        "-time", "2", "-wt", "4", "-gt", str(max(20, min(int(global_timeout_sec), 3600))),
        "-num", "10", "-f", "json", "-o", str(Path(json_out_path).resolve()),
    ]

    ports = (ports_spec or "").strip()
    if ports and profile not in ("icmp_only",):
        if not re.fullmatch(r"[0-9,\-\s]+", ports):
            raise ValueError("fscan 端口参数仅支持数字、逗号与连字符。")
        args.extend(["-p", ports])

    if profile == "service_only":
        args.append("-nopoc")
    elif profile == "all_poc":
        args.append("-full")
    elif profile == "icmp_only":
        args.extend(["-m", "icmp", "-nopoc"])

    if rate_per_min and int(rate_per_min) > 0:
        args.extend(["-rate", str(int(rate_per_min))])
    args.extend(extra)
    return args


def parse_fscan_report(json_path: str | Path) -> tuple[list[Finding], list[HostInfo], dict]:
    """解析 fscan `-f json -o` 输出的 JSON 报告，返回 (漏洞 Finding 列表, 富化 HostInfo 列表, 统计信息)。

    按 v2.2.4 真实字段解析：顶层键 vulns（TypeVuln 详情在 details 字典）与 ports/services 分离存放。
    注意 fscan 的 details.protocol 是应用层协议名（如 "http"），写入 PortInfo.protocol 时必须固定为传输层 "tcp"。
    """
    p = Path(json_path)
    if not p.is_file():
        raise FileNotFoundError(f"fscan 未生成 JSON 输出文件：{p}")
    data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    findings: list[Finding] = []
    hosts_map: dict[str, HostInfo] = {}

    def ensure_host(ip: str) -> HostInfo:
        h = hosts_map.get(ip)
        if h is None:
            h = HostInfo(ip=ip, status="up", sources=["fscan"])
            hosts_map[ip] = h
        elif "fscan" not in h.sources:
            h.sources.append("fscan")
        return h

    for item in data.get("hosts") or []:
        ip = str(item.get("target") or "").strip()
        if ip:
            ensure_host(ip)

    for item in data.get("ports") or []:
        ip = str(item.get("target") or "").strip()
        det = item.get("details") or {}
        try:
            port = int(det.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if ip and port:
            h = ensure_host(ip)
            h.upsert_port(PortInfo(port=port, protocol="tcp", state="open", service=SERVICE_DB.service_name(port), source="fscan"))

    for item in data.get("services") or []:
        target = str(item.get("target") or "")
        det = item.get("details") or {}
        ip = target.split(":")[0]
        try:
            port = int(det.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if ":" in target and not port:
            try:
                port = int(target.rsplit(":", 1)[1])
            except ValueError:
                port = 0
        if not port:
            u = urlparse(target if "://" in target else f"http://{target}")
            port = u.port or 0
        if not ip:
            continue
        service = str(det.get("service") or det.get("protocol") or SERVICE_DB.service_name(port))
        title = str(det.get("title") or "").strip()
        server = str(det.get("server") or "").strip()
        banner = str(det.get("banner") or "").strip()
        status_code = det.get("status") or ""
        btxt = f"HTTP {status_code} {server}"[:120] if det.get("is_web") else banner[:150]
        if title:
            btxt += f" | Title: {title}"[:120]
        # fscan details.protocol 存的是应用层协议名（如 http），传输层端口扫描协议固定 tcp（仅明确 udp 时用 udp）
        transport = "udp" if str(det.get("protocol", "")).lower() == "udp" else "tcp"
        pi = PortInfo(
            port=port, protocol=transport, state="open",
            service=service, product=str(det.get("product") or "") if not det.get("is_web") else "",
            version="", extra_info=server, banner=btxt, source="fscan",
        )
        h = ensure_host(ip)
        h.upsert_port(pi)

    for item in data.get("vulns") or []:
        target = str(item.get("target") or "")
        status = str(item.get("status") or "")
        det = item.get("details") or {}
        u = urlparse(target if "://" in target else f"http://{target}")
        ip = u.hostname or target.split(":")[0]
        port = int(det.get("port") or u.port or (443 if u.scheme == "https" else 80) or 0)

        rule_id = str(det.get("vulnerability_type") or det.get("poc") or "fscan-poc")
        vname = str(det.get("vulnerability_name") or "").strip()
        title = vname or rule_id.replace("poc-yaml-", "") or (status if status != "vulnerable" else "fscan PoC 检出风险")
        refs = det.get("references") or []
        if isinstance(refs, str):
            refs = [refs]
        refs = [str(r) for r in refs if r][:10]
        desc = str(det.get("description") or "").strip()
        params = det.get("parameters") or {}

        # 服务级漏洞（非 HTTP PoC）有时 status 是漏洞名，details 不同
        if not desc and status and status.lower() != "vulnerable":
            desc = f"fscan 模块状态：{status}"
        blob_for_sev = f"{rule_id} {title} {desc}".lower()
        sev = "medium"
        if any(k in blob_for_sev for k in ("rce", "命令执行", "代码执行", "command-injection", "remote code")):
            sev = "high"
        elif any(k in blob_for_sev for k in ("unauth", "未授权", "auth-bypass", "认证绕过", "sql注入", "sqli", "sql-injection")):
            sev = "high"
        elif any(k in blob_for_sev for k in ("leak", "泄露", "泄漏", "disclosure", "backup", "备份", "exposure", "directory-listing")):
            sev = "low"
        cves = _cves_in(" ".join(refs) + " " + rule_id + " " + desc)
        cvss = _parse_cvss(desc)

        ev_parts = [f"命中目标：{target}", f"PoC 规则：{rule_id}" + (f" ({vname})" if vname else "")]
        if params:
            ev_parts.append("验证参数特征：" + json.dumps(params, ensure_ascii=False)[:400])
        if desc:
            ev_parts.append("详情：" + desc[:800])

        f = Finding(
            host=ip, port=port, title=title[:160], severity=sev,
            canonical=compute_canonical("fscan", rule_id, title, cves),
            rule_id=rule_id, cvss=cvss, service="http" if u.scheme in ("http", "https") else SERVICE_DB.service_name(port),
            cve_ids=cves, tools=["fscan"], tool_evidence={"fscan": "\n".join(ev_parts)[:3000]},
            description=desc[:1500] or f"fscan 内置 PoC 规则 {rule_id} 主动探测命中（返回特征匹配）",
            remediation="根据漏洞类型升级受影响服务到官方修复版本，或通过 WAF/访问控制临时拦截对应利用特征。建议结合 Nuclei/Nmap 交叉验证减少 PoC 误报。",
            confidence="较高（fscan PoC 命中）",
            references=refs,
        )
        findings.append(f)

    summary = data.get("summary") or {}
    return findings, list(hosts_map.values()), summary


# ---------------- 子进程流式执行工具（防管道死锁、支持取消与超时强杀进程树） ----------------

def _exec_streaming(
    args: list[str],
    cwd: str,
    cancel_event: threading.Event,
    timeout_sec: float,
    on_line=None,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, list[str], bool]:
    """运行外部子进程并流式按行读取输出，支持超时杀进程树与外部取消，返回 (退出码, 末尾日志, 是否被取消/超时)。

    防管道死锁关键实现：
        Popen(bufsize=0) 返回无缓冲原始 FileIO，没有 read1()，必须用 read(16384)（有数据立即返回），
        且读取线程异常必须捕获并通知主循环，否则管道缓冲区写满会静默卡死子进程（v1.1.0 实测踩坑）。
    网络隔离：清空子进程 HTTP_PROXY/HTTPS_PROXY 并设置 NO_PROXY=*，防止内网扫描被本机代理软件截胡。
    """
    env = os.environ.copy()
    # 防止本机代理环境变量把内网扫描流量导向代理软件
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env[k] = ""
    env["NO_PROXY"] = "*"
    if extra_env:
        env.update(extra_env)

    proc = subprocess.Popen(
        args, cwd=cwd, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        bufsize=0, creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
    )
    q: queue.Queue[str | None] = queue.Queue()
    lines_tail: list[str] = []
    lock = threading.Lock()

    def reader() -> None:
        buf = bytearray()
        try:
            while True:
                # bufsize=0 时 stdout 是原始 FileIO，无 read1；FileIO.read 在有数据时立即返回不等待填满
                if hasattr(proc.stdout, "read1"):
                    block = proc.stdout.read1(65536)
                else:
                    block = proc.stdout.read(16384)
                if not block:
                    break
                buf.extend(block)
                while True:
                    idx = buf.find(b"\n")
                    if idx < 0:
                        break
                    raw = bytes(buf[:idx]).rstrip(b"\r")
                    del buf[: idx + 1]
                    text = decode_console(raw)
                    q.put(text)
                    with lock:
                        lines_tail.append(text)
                        if len(lines_tail) > 400:
                            lines_tail.pop(0)
            if buf:
                t = decode_console(bytes(buf))
                q.put(t)
                with lock:
                    lines_tail.append(t)
        except Exception as exc:
            msg = f"[NetScope] 子进程输出读取线程异常：{type(exc).__name__}: {exc}"
            q.put(msg)
            with lock:
                lines_tail.append(msg)
        finally:
            q.put(None)

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    started = time.monotonic()
    stopped = False
    while True:
        if cancel_event.is_set() and proc.poll() is None:
            stopped = True
            terminate_process_tree(proc.pid)
        if time.monotonic() - started > timeout_sec and proc.poll() is None:
            with lock:
                lines_tail.append(f"[NetScope] 超过引擎最长时限 {timeout_sec:.0f}s，已自动终止该工具进程。")
            terminate_process_tree(proc.pid)
        try:
            item = q.get(timeout=0.2)
            if item is None:
                # 等待 reader 结束但进程还未退出（输出完缓冲仍在退出中）
                if proc.poll() is not None:
                    break
            elif on_line:
                try:
                    on_line(item)
                except Exception:
                    pass
        except queue.Empty:
            if proc.poll() is not None and not t.is_alive():
                break
            if time.monotonic() - started > timeout_sec + 5 and proc.poll() is None:
                terminate_process_tree(proc.pid)
                break
    try:
        rc = proc.wait(timeout=8)
    except Exception:
        terminate_process_tree(proc.pid)
        rc = -9
    with lock:
        tail = list(lines_tail)
    return int(rc if rc is not None else -1), tail, stopped or cancel_event.is_set()


# ---------------- 漏洞扫描配置与结果容器 ----------------

@dataclass
class VulnScanOptions:
    # 引擎开关
    use_nse: bool = True
    use_baseline: bool = True
    use_nuclei: bool = True
    use_fscan: bool = True
    use_vulners: bool = False  # 在线第三方 CVE 关联，默认关闭（会把版本号发给 vulners.com）
    use_openvas: bool = False

    # Nmap NSE 选项
    nse_full_safe_set: bool = False
    nse_baseline_scripts: bool = True
    nse_deep_service: bool = False  # False 使用 --version-light 轻量服务识别，大幅加快漏洞脚本前置探测

    # Nuclei 选项
    nuclei_profile: str = "auto"  # auto (-as), cve_critical, exposure, custom
    nuclei_tags: str = ""
    nuclei_severities: str = "low,medium,high,critical"
    nuclei_rate_limit: int = 100
    nuclei_concurrency: int = 25
    nuclei_timeout_sec: int = 5
    nuclei_allow_interactsh: bool = False

    # fscan 选项
    fscan_profile: str = "safe_poc"  # safe_poc | service_only | all_poc | icmp_only
    fscan_threads: int = 100
    fscan_global_timeout: int = 180
    fscan_rate_per_min: int = 0
    fscan_extra_args: str = ""

    # 通用
    pre_probe_missing_ports: bool = True
    nmap_path: str = ""
    nuclei_path: str = ""
    fscan_path: str = ""

    # OpenVAS GMP 连接信息（password 仅存内存）
    openvas_params: OpenVasConnectionParams = field(default_factory=lambda: OpenVasConnectionParams())
    openvas_config_id: str = ""
    openvas_config_name: str = ""
    openvas_target_id: str = ""


@dataclass
class VulnRunResult:
    findings: list[Finding] = field(default_factory=list)
    raw_finding_count: int = 0
    engine_stats: dict[str, dict] = field(default_factory=dict)
    enriched_hosts: list[HostInfo] = field(default_factory=list)
    openvas_xml_paths: list[str] = field(default_factory=list)
    elapsed: float = 0.0
    cancelled: bool = False


class _LiveAggregator:
    def __init__(self, callback=None) -> None:
        self.items: dict[str, Finding] = {}
        self.raw_count = 0
        self.by_tool_count: dict[str, int] = {}
        self.lock = threading.Lock()
        self.callback = callback

    def add(self, f: Finding) -> None:
        with self.lock:
            self.raw_count += 1
            for t in f.tools:
                self.by_tool_count[t] = self.by_tool_count.get(t, 0) + 1
            if f.uid in self.items:
                self.items[f.uid].upsert_from(f)
            else:
                self.items[f.uid] = copy.deepcopy(f)
            snap = copy.deepcopy(self.items[f.uid])
        if self.callback:
            try:
                self.callback(snap)
            except Exception:
                pass

    def all(self) -> list[Finding]:
        with self.lock:
            lst = [copy.deepcopy(x) for x in self.items.values()]
        lst.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.host, f.port, f.title))
        return lst


# ---------------- 各引擎实现 ----------------

def _run_baseline_engine(
    targets_ports: dict[str, list[int]],
    port_objects: dict[str, list[PortInfo]],
    cancel_event: threading.Event,
    agg: _LiveAggregator,
    engine_cb,
    host_enrich_cb,
) -> dict:
    t0 = time.monotonic()
    hosts = list(targets_ports.keys())
    done = 0
    findings_n = 0

    def one(ip: str) -> None:
        nonlocal done, findings_n
        if cancel_event.is_set():
            return
        objs = port_objects.get(ip) or []
        if not objs:
            objs = [PortInfo(port=p, state="open", source="connect") for p in targets_ports.get(ip, [])]
        r = audit_host_ports(ip, objs, timeout=2.0, cancel_event=cancel_event)
        for f in r.findings:
            findings_n += 1
            agg.add(f)
        if r.enriched_ports or targets_ports.get(ip):
            h = HostInfo(ip=ip, status="up", sources=["原生基线审计"])
            for p in r.enriched_ports:
                h.upsert_port(p)
            for p in objs:
                h.upsert_port(p)
            host_enrich_cb(h)
        done += 1
        if engine_cb:
            pct = int(done / max(1, len(hosts)) * 100)
            engine_cb("baseline", pct, "running" if done < len(hosts) else "done", f"已审计 {done}/{len(hosts)} 台主机 · 触发 {findings_n} 项风险线索")

    if engine_cb:
        engine_cb("baseline", 1, "running", f"正在对 {len(hosts)} 台主机执行未授权/TLS/HTTP 基线检查…")
    with futures.ThreadPoolExecutor(max_workers=min(24, max(1, len(hosts)))) as pool:
        futs = [pool.submit(one, ip) for ip in hosts]
        for fut in futures.as_completed(futs):
            if cancel_event.is_set():
                break
            try:
                fut.result()
            except Exception as exc:
                if engine_cb:
                    engine_cb("baseline", int(done / max(1, len(hosts)) * 100), "running", f"部分主机审计异常已跳过：{str(exc)[:80]}")
    if engine_cb:
        engine_cb("baseline", 100, "cancelled" if cancel_event.is_set() else "done", f"原生基线审计结束：{findings_n} 条检测记录，耗时 {time.monotonic() - t0:.1f}s")
    return {"duration": round(time.monotonic() - t0, 2), "count": findings_n}


def _run_nse_engines(
    targets_ports: dict[str, list[int]],
    options: VulnScanOptions,
    cancel_event: threading.Event,
    agg: _LiveAggregator,
    engine_cb,
    log_cb,
    host_enrich_cb,
) -> dict:
    t0 = time.monotonic()
    nmap_path = options.nmap_path
    if not nmap_path:
        if engine_cb:
            engine_cb("nse", 100, "error", "未找到 nmap.exe，跳过 NSE 漏洞扫描")
        return {"error": "未找到 nmap.exe", "count": 0}

    scripts = get_safe_nse_vuln_scripts(nmap_path, full=options.nse_full_safe_set)
    if options.nse_baseline_scripts:
        scripts = sorted(set(scripts) | {"ftp-anon", "http-methods"})
    targets = list(targets_ports.keys())
    work = Path(tempfile.mkdtemp(prefix="ns_nse_vuln_"))
    count_n = 0
    archive_str = ""
    last_code = 0
    any_stopped = False
    nmap_dir = str(Path(nmap_path).resolve().parent)
    batch_size = 12
    batches = [targets[i : i + batch_size] for i in range(0, len(targets), batch_size)]
    total_batches = max(1, len(batches))

    try:
        for b_idx, b_hosts in enumerate(batches):
            if cancel_event.is_set():
                break
            b_ports = sorted({p for ip in b_hosts for p in targets_ports.get(ip, []) if 1 <= p <= 65535})
            if not b_ports:
                b_ports = list(dict.fromkeys(SERVICE_DB.top_ports(150)))
            if len(b_ports) > 1200:
                b_ports = b_ports[:1200]
            ports_csv = ",".join(str(p) for p in b_ports)
            xml_path = (work / f"nse_batch_{b_idx}.xml").resolve()
            svc_args = ["-sV"] if options.nse_deep_service else ["-sV", "--version-light"]
            args = [
                nmap_path, *svc_args, "-n", "-T4", "-Pn",
                "-p", ports_csv,
                "--script", ",".join(scripts),
                "--script-timeout", "10s", "--host-timeout", "50s",
                "--max-retries", "1",
                "--stats-every", "4s", "-v", "-oX", str(xml_path),
                *b_hosts,
            ]
            if engine_cb:
                engine_cb("nse", int(b_idx / total_batches * 95), "running", f"Nmap 第 {b_idx + 1}/{total_batches} 批（{len(b_hosts)} 台）安全 NSE 扫描中，共 {len(scripts)} 个精选脚本…")

            base_pct = int(b_idx / total_batches * 95)
            span = max(3, int(95 / total_batches))

            def nmap_line(line: str, _base=base_pct, _span=span) -> None:
                if log_cb and ("Stats" in line or "Discovered open" in line or "NSE" in line):
                    log_cb("[Nmap NSE] " + line[:220])
                m = re.search(r"(\d+(?:\.\d+)?)%\s*done", line)
                if m and engine_cb:
                    sub = max(0, min(100, float(m.group(1))))
                    pct = min(98, int(_base + sub / 100.0 * _span))
                    engine_cb("nse", pct, "running", f"Nmap 安全漏洞脚本执行中 · 批次 {b_idx + 1}/{total_batches} · {int(sub)}%")

            # 单批硬超时：12 台约 110 秒上限，防止慢脚本拖死整个工具
            batch_timeout = max(80, min(240, len(b_hosts) * 10 + 30))
            code, tail, stopped = _exec_streaming(
                args, cwd=nmap_dir, cancel_event=cancel_event, timeout_sec=batch_timeout,
                on_line=nmap_line, extra_env={"NMAPDIR": nmap_dir},
            )
            last_code = code
            any_stopped = any_stopped or stopped
            if xml_path.is_file() and xml_path.stat().st_size > 0:
                try:
                    rep = parse_nmap_xml(xml_path, include_down=False)
                    ensure_dirs()
                    archive = HISTORY_DIR / f"nse_vuln_{time.strftime('%Y%m%d_%H%M%S')}_b{b_idx}.xml"
                    shutil.copy2(xml_path, archive)
                    archive_str = str(archive)
                    host_enrich_cb(list(rep.hosts))
                    if options.use_nse:
                        for f in extract_nse_findings_from_report(rep, "Nmap NSE"):
                            count_n += 1
                            agg.add(f)
                    if log_cb:
                        log_cb(f"[Nmap NSE] 批次 {b_idx + 1} 完成：在线主机 {len(rep.hosts)} 台，累计 NSE 风险命中 {count_n} 条。")
                except Exception as exc:
                    if log_cb:
                        log_cb(f"[Nmap NSE] 批次 {b_idx + 1} XML 解析失败：{exc}")
            elif stopped and log_cb:
                log_cb(f"[Nmap NSE] 批次 {b_idx + 1} 超时或被取消，未产出完整 XML，继续处理后续批次。")

        # 可选的在线 vulners 关联（单独进程，显式调用脚本）
        v_count = 0
        if options.use_vulners and not cancel_event.is_set():
            if engine_cb:
                engine_cb("vulners", 10, "running", "正在运行 vulners.nse 在线查询（会向 vulners.com 发送服务版本信息）…")
            vx = (work / "vulners.xml").resolve()
            vargs = [
                nmap_path, "-sV", "--version-light", "-n", "-Pn", "-T4",
                "--script", "vulners", "--script-timeout", "20s",
                "-p", ports_csv, "-oX", str(vx), *targets,
            ]
            _exec_streaming(vargs, cwd=nmap_dir, cancel_event=cancel_event, timeout_sec=600, on_line=None, extra_env={"NMAPDIR": nmap_dir})
            if vx.is_file():
                try:
                    vrep = parse_nmap_xml(vx, include_down=False)
                    vf = extract_vulners_candidates(vrep)
                    for f in vf:
                        v_count += 1
                        agg.add(f)
                except Exception as exc:
                    if log_cb:
                        log_cb(f"[vulners] 解析异常：{exc}")
            if engine_cb:
                engine_cb("vulners", 100, "done" if not cancel_event.is_set() else "cancelled", f"vulners 在线关联完成：{v_count} 个端口汇总条目")

        status = "cancelled" if (cancel_event.is_set() or any_stopped) else ("done" if last_code == 0 else "done_warn")
        if engine_cb:
            engine_cb("nse", 100 if not cancel_event.is_set() else 0, status, f"Nmap NSE 结束：{count_n} 条漏洞命中，耗时 {time.monotonic() - t0:.1f}s（退出码 {last_code}）")
        return {"duration": round(time.monotonic() - t0, 2), "count": count_n, "exit_code": last_code, "scripts_count": len(scripts), "archived_xml": archive_str}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def report_to_hosts(rep: NmapReport) -> list[HostInfo]:
    return rep.hosts


def host_enrich_list_adapter(v):
    if isinstance(v, list):
        return v
    return [v]


def _run_nuclei_engine(
    targets_ports: dict[str, list[int]],
    options: VulnScanOptions,
    cancel_event: threading.Event,
    agg: _LiveAggregator,
    engine_cb,
    log_cb,
) -> dict:
    t0 = time.monotonic()
    nexe = find_nuclei(options.nuclei_path)
    if not nexe:
        if engine_cb:
            engine_cb("nuclei", 100, "skipped", "未找到 nuclei.exe，已跳过 Nuclei 引擎（可在设置中配置路径）")
        return {"skipped": True, "count": 0}

    # 确保模板库存在（优先解压随包模板压缩包）
    try:
        tpl_dir, tpl_count = ensure_nuclei_templates(
            progress_cb=lambda p, m: engine_cb and engine_cb("nuclei", int(p * 0.1), "preparing", m),
            cancel_event=cancel_event, force_online=False,
        )
    except Exception as exc:
        if engine_cb:
            engine_cb("nuclei", 100, "error", f"Nuclei 模板库准备失败：{str(exc)[:140]}")
        return {"error": str(exc), "count": 0}

    # 构造目标列表：已知 HTTP 端口给显式 URL（含 https），同时给裸主机供 network/tcp/ssl 模板使用
    lines: list[str] = []
    for ip, plist in targets_ports.items():
        lines.append(ip)
        for p in plist:
            if p in (80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8090, 8888, 9000, 9090, 9200, 10000):
                lines.append(f"http://{ip}:{p}")
            elif p in (443, 8443, 9443):
                lines.append(f"https://{ip}:{p}")
    lines = list(dict.fromkeys(lines))

    work = Path(tempfile.mkdtemp(prefix="ns_nuclei_"))
    count_n = 0
    try:
        list_file = (work / "targets.txt").resolve()
        list_file.write_text("\n".join(lines), encoding="utf-8")

        args = [
            nexe, "-l", str(list_file),
            "-t", tpl_dir,
            "-jsonl", "-silent", "-no-color", "-duc",
            "-rl", str(max(10, min(int(options.nuclei_rate_limit), 1000))),
            "-c", str(max(1, min(int(options.nuclei_concurrency), 200))),
            "-timeout", str(max(2, min(int(options.nuclei_timeout_sec), 30))),
            "-retries", "1", "-mhe", "8",
            "-etags", "dos,fuzz,intrusive,bruteforce,fuzzer",
            "-ept", "headless,code,file",
        ]
        if not options.nuclei_allow_interactsh:
            args.append("-ni")
        args.extend(["-s", options.nuclei_severities or "low,medium,high,critical"])

        if options.nuclei_profile == "auto":
            args.append("-as")
        elif options.nuclei_profile == "cve_critical":
            args.extend(["-tags", "cve"])
            # 覆盖严重度仅 high/critical
            for idx, tok in enumerate(list(args)):
                if tok == "-s" and idx + 1 < len(args):
                    args[idx + 1] = "high,critical"
                    break
        elif options.nuclei_profile == "exposure":
            args.extend(["-tags", "exposure,misconfig"])
        elif options.nuclei_profile == "custom" and options.nuclei_tags.strip():
            args.extend(["-tags", options.nuclei_tags.strip()])

        if engine_cb:
            engine_cb("nuclei", 10, "running", f"Nuclei 启动中（模板库 {tpl_count:,} 个模板，按当前配置过滤执行）…")

        def parse_nuclei_json_line(line: str) -> None:
            nonlocal count_n
            s = line.strip()
            if not s.startswith("{"):
                if log_cb and s and not s.startswith("[["):  # 过滤 banner/ANSI
                    log_cb("[Nuclei] " + s[:220])
                return
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                return
            info = obj.get("info") or {}
            sev = normalize_severity(info.get("severity", "info"))
            rule_id = str(obj.get("template-id") or obj.get("templateID") or "nuclei-template")
            title = str(info.get("name") or rule_id)
            matched = str(obj.get("matched-at") or obj.get("host") or "")
            host = ""
            port = 0
            u = urlparse(matched if "://" in matched else f"tcp://{matched}")
            host = u.hostname or matched.split(":")[0]
            try:
                port = u.port or 0
            except ValueError:
                port = 0
            if not port and ":" in matched and "://" not in matched:
                try:
                    port = int(matched.rsplit(":", 1)[1])
                except ValueError:
                    pass
            cls = info.get("classification") or {}
            cve_raw = cls.get("cve-id") or []
            if isinstance(cve_raw, str):
                cve_ids = [cve_raw.upper()] if cve_raw.strip() else []
            else:
                cve_ids = [str(x).upper() for x in cve_raw if x]
            extra_cves = _cves_in(s)
            for c in extra_cves:
                if c not in cve_ids and len(cve_ids) < 10:
                    cve_ids.append(c)
            cvss_raw = cls.get("cvss-score")
            try:
                cvss = float(cvss_raw) if cvss_raw is not None and str(cvss_raw) != "" else None
            except (ValueError, TypeError):
                cvss = None

            evidence_parts = [f"匹配位置：{matched}", f"模板：{rule_id}"]
            if obj.get("matcher-name"):
                evidence_parts.append(f"匹配器：{obj.get('matcher-name')}")
            extracted = obj.get("extracted-results") or []
            if extracted:
                evidence_parts.append("提取证据：" + ", ".join(str(x) for x in extracted[:8])[:300])
            refs = info.get("reference") or []
            if isinstance(refs, str):
                refs = [refs]

            f = Finding(
                host=host, port=port, title=title[:160], severity=sev,
                canonical=compute_canonical("Nuclei", rule_id, title, cve_ids),
                rule_id=rule_id, cvss=cvss, service="http" if u.scheme in ("http", "https") else "",
                cve_ids=cve_ids, tools=["Nuclei"],
                tool_evidence={"Nuclei": "\n".join(evidence_parts)[:3000]},
                description=str(info.get("description") or title)[:1800],
                remediation=str(info.get("remediation") or "请参考模板详情与官方安全公告修复对应组件，或通过访问控制限制暴露面。")[:2000],
                confidence="确认（Nuclei 模板匹配）",
                references=[str(r) for r in refs if isinstance(r, str)][:8],
            )
            count_n += 1
            agg.add(f)
            if count_n % 5 == 0 and engine_cb:
                engine_cb("nuclei", min(95, 10 + count_n % 80), "running", f"Nuclei 持续扫描中 · 已检出 {count_n} 条结果")

        # 主循环读取 stdout：为了把 JSONL 实时解析，用临时回调包装
        code, tail, stopped = _exec_streaming(
            args, cwd=str(work), cancel_event=cancel_event,
            timeout_sec=max(300, min(3600, len(targets_ports) * 420)),
            on_line=parse_nuclei_json_line, extra_env=None,
        )
        status = "cancelled" if (cancel_event.is_set() or stopped) else ("done" if code in (0, 1) else "error")
        if engine_cb:
            engine_cb("nuclei", 100, status, f"Nuclei 结束：检出 {count_n} 条，耗时 {time.monotonic() - t0:.1f}s（退出码 {code}）")
        return {"duration": round(time.monotonic() - t0, 2), "count": count_n, "exit_code": code}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _run_fscan_engine(
    targets_ports: dict[str, list[int]],
    options: VulnScanOptions,
    cancel_event: threading.Event,
    agg: _LiveAggregator,
    engine_cb,
    log_cb,
    host_enrich_cb,
) -> dict:
    t0 = time.monotonic()
    fexe = find_fscan(options.fscan_path)
    if not fexe:
        if engine_cb:
            engine_cb("fscan", 100, "skipped", "未找到 fscan.exe，已跳过 fscan 引擎")
        return {"skipped": True, "count": 0}

    target_spec = " ".join(targets_ports.keys())
    ports_union = sorted({p for plist in targets_ports.values() for p in plist if 1 <= p <= 65535})
    ports_spec = ",".join(str(p) for p in ports_union[:300]) if ports_union else ""
    if ports_union and len(ports_union) > 300:
        # fscan -p 范围过长容易命令行臃肿，超过 300 个时省略 -p 让 fscan 用内置常用端口表
        ports_spec = ""

    work = Path(tempfile.mkdtemp(prefix="ns_fscan_"))
    count_n = 0
    try:
        json_out = work / "fscan_result.json"
        try:
            args = build_fscan_args(
                fexe, target_spec, ports_spec, str(json_out),
                profile=options.fscan_profile,
                threads=options.fscan_threads,
                global_timeout_sec=options.fscan_global_timeout,
                rate_per_min=options.fscan_rate_per_min,
                extra_args=options.fscan_extra_args,
            )
        except ValueError as exc:
            if engine_cb:
                engine_cb("fscan", 100, "error", f"fscan 参数安全检查拦截：{exc}")
            return {"error": str(exc), "count": 0}

        if engine_cb:
            engine_cb("fscan", 5, "running", f"fscan 启动（安全模式：强制 -nobr 禁爆破、-noredis 禁利用；profile={options.fscan_profile}）…")

        last_line_time = [time.monotonic()]

        def fscan_line(line: str) -> None:
            s = line.strip()
            if not s:
                return
            if log_cb:
                log_cb("[fscan] " + s[:240])
            if s.startswith("[+]") or "POC" in s or "vuln" in s.lower():
                engine_cb and engine_cb("fscan", min(90, 15 + (int(time.monotonic() - t0) % 70)), "running", s[:120])

        timeout_hard = max(options.fscan_global_timeout, 30) + 40
        code, tail, stopped = _exec_streaming(
            args, cwd=str(work), cancel_event=cancel_event, timeout_sec=timeout_hard, on_line=fscan_line,
        )
        findings: list[Finding] = []
        enriched: list[HostInfo] = []
        summary: dict = {}
        if json_out.is_file() and json_out.stat().st_size > 0:
            try:
                findings, enriched, summary = parse_fscan_report(json_out)
                ensure_dirs()
                archive = HISTORY_DIR / f"fscan_{time.strftime('%Y%m%d_%H%M%S')}.json"
                shutil.copy2(json_out, archive)
            except Exception as exc:
                if log_cb:
                    log_cb(f"[fscan] JSON 报告解析失败：{exc}")
        for f in findings:
            count_n += 1
            agg.add(f)
        if enriched:
            host_enrich_cb(enriched)

        status = "cancelled" if (cancel_event.is_set() or stopped) else ("done" if code == 0 else "done_warn")
        msg = f"fscan 结束：{summary.get('total_vulns', len(findings)) if summary else len(findings)} 个漏洞记录（解析 {len(findings)} 条），服务记录 {summary.get('total_services', '?')}，耗时 {time.monotonic() - t0:.1f}s"
        if engine_cb:
            engine_cb("fscan", 100, status, msg)
        return {"duration": round(time.monotonic() - t0, 2), "count": count_n, "exit_code": code, "fscan_summary": summary}
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------- 总编排入口 ----------------

def run_multi_vuln_scan(
    targets_ports: dict[str, list[int]],
    options: VulnScanOptions,
    progress_cb=None,
    cancel_event: threading.Event | None = None,
    on_finding=None,
    on_engine_status=None,
    on_log=None,
    port_objects: dict[str, list[PortInfo]] | None = None,
) -> VulnRunResult:
    """并行编排多个漏洞扫描引擎，跨引擎实时去重合并并返回富化主机列表。"""
    started = time.monotonic()
    cancel_event = cancel_event or threading.Event()
    result = VulnRunResult(cancelled=False)
    agg = _LiveAggregator(callback=on_finding)
    host_map: dict[str, HostInfo] = {}
    host_lock = threading.Lock()
    stats: dict[str, dict] = {}
    engine_progress: dict[str, int] = {}
    stats_lock = threading.Lock()

    def emit_engine(key: str, pct: int, status: str, msg: str) -> None:
        with stats_lock:
            engine_progress[key] = max(0, min(100, int(pct)))
            st = stats.setdefault(key, {})
            st["percent"] = max(0, min(100, int(pct)))
            st["status"] = status
            st["message"] = msg
        if on_engine_status:
            try:
                on_engine_status(key, max(0, min(100, int(pct))), status, msg)
            except Exception:
                pass

    def merge_hosts_payload(payload) -> None:
        items = host_enrich_list_adapter(payload)
        with host_lock:
            for h in items:
                if not isinstance(h, HostInfo) or not h.ip:
                    continue
                if h.ip in host_map:
                    host_map[h.ip].merge(h)
                else:
                    host_map[h.ip] = copy.deepcopy(h)

    # 预处理：把富化后的主机和基线已知端口整理清楚
    tports = {ip: sorted(set(int(p) for p in plist if 1 <= int(p) <= 65535)) for ip, plist in targets_ports.items() if ip}
    port_objects_in = dict(port_objects or {})
    # 从资产库合并已有端口对象供原生审计（拿 service/banner）
    for ip in tports:
        existing_objs = port_objects_in.get(ip) or []
        for op in existing_objs:
            if op.state.startswith("open") and op.port not in tports[ip]:
                tports[ip].append(op.port)
        tports[ip] = sorted(set(tports[ip]))

    # 若用户提供了主机但完全没有已知端口，先做一轮轻量端口预探测（避免漏洞引擎空跑）
    missing_hosts = [ip for ip, plist in tports.items() if not plist]
    if missing_hosts and options.pre_probe_missing_ports and not cancel_event.is_set():
        if progress_cb:
            progress_cb(3, f"部分目标（{len(missing_hosts)} 台）尚无端口信息，先并发预探测 Top 150 端口…")
        top150 = list(dict.fromkeys(SERVICE_DB.top_ports(150)))[:150]
        with futures.ThreadPoolExecutor(max_workers=min(8, len(missing_hosts))) as pool:
            futs = {pool.submit(scan_tcp_ports, ip, top150, 60, 0.45, True, None, cancel_event, False): ip for ip in missing_hosts}
            for fut in futures.as_completed(futs):
                ip = futs[fut]
                try:
                    pr = fut.result()
                except Exception:
                    continue
                open_nums = [p.port for p in pr.open_ports]
                tports[ip] = open_nums
                h = HostInfo(ip=ip, status="up", sources=["漏洞前端口预探测"])
                for p in pr.open_ports:
                    h.upsert_port(p)
                merge_hosts_payload([h])
    for ip in tports:
        port_objects_in.setdefault(ip, [PortInfo(port=p, state="open") for p in tports[ip]])

    tasks: dict[str, tuple] = {}
    if options.use_baseline:
        tasks["baseline"] = (_run_baseline_engine, (tports, port_objects_in, cancel_event, agg, emit_engine, merge_hosts_payload))
    if options.use_nse or options.use_vulners:
        # 若只选了在线 vulners 没选本地 NSE，仍需要 Nmap 进程但关闭 NSE 漏洞提取？实现简单同跑并标记
        tasks["nse"] = (_run_nse_engines, (tports, options, cancel_event, agg, emit_engine, on_log, merge_hosts_payload))
    if options.use_nuclei:
        tasks["nuclei"] = (_run_nuclei_engine, (tports, options, cancel_event, agg, emit_engine, on_log))
    if options.use_fscan:
        tasks["fscan"] = (_run_fscan_engine, (tports, options, cancel_event, agg, emit_engine, on_log, merge_hosts_payload))

    def run_openvas_wrapper() -> dict:
        try:
            emit_engine("openvas", 2, "running", f"正在连接 OpenVAS/GVM {options.openvas_params.host}…")
            res = run_gvm_remote_scan(
                options.openvas_params,
                list(tports.keys()),
                config_id=options.openvas_config_id,
                config_name=options.openvas_config_name,
                target_id=options.openvas_target_id,
                poll_interval_sec=8.0,
                cancel_event=cancel_event,
                progress_cb=lambda p, m: emit_engine("openvas", p, "running", m),
                on_log=(lambda s: on_log("[OpenVAS] " + s) if on_log else None),
            )
            for f in res["findings"]:
                agg.add(f)
            emit_engine("openvas", 100, "cancelled" if res["status"] not in ("Done", "done") else "done", f"OpenVAS 结束（{res['status']}）：{len(res['findings'])} 条发现")
            return {"duration": 0.0, "count": len(res["findings"]), "xml_path": res["xml_path"], "task_id": res["task_id"]}
        except Exception as exc:
            emit_engine("openvas", 100, "error", f"OpenVAS 引擎异常：{str(exc)[:180]}")
            return {"error": str(exc), "count": 0}

    if options.use_openvas:
        tasks["openvas"] = (run_openvas_wrapper, ())

    if not tasks:
        raise ValueError("请至少勾选一个漏洞扫描引擎。")

    with futures.ThreadPoolExecutor(max_workers=len(tasks), thread_name_prefix="ns-vuln-eng") as pool:
        fut_map = {}
        for key, (fn, fargs) in tasks.items():
            # 给共享统计表预热状态，前端立即显示所有引擎已就绪
            emit_engine(key, 0, "queued", f"{key} 引擎已加入并发队列…")

            def wrapped(k=key, f=fn, a=fargs):
                t0 = time.monotonic()
                try:
                    r = f(*a)
                    r.setdefault("duration", round(time.monotonic() - t0, 2))
                    return r
                except Exception as exc:
                    emit_engine(k, 100, "error", f"{k} 引擎异常终止：{str(exc)[:160]}")
                    return {"error": str(exc), "duration": round(time.monotonic() - t0, 2)}

            fut_map[pool.submit(wrapped)] = key

        total_engines = len(fut_map)
        completed = 0
        for fut in futures.as_completed(fut_map):
            key = fut_map[fut]
            try:
                r = fut.result()
            except Exception as exc:
                r = {"error": str(exc)}
            with stats_lock:
                old = stats.get(key, {})
                old.update(r)
                stats[key] = old
            completed += 1
            if progress_cb:
                overall = int(completed / total_engines * 100)
                progress_cb(overall, f"漏洞扫描引擎进度：已完成 {completed}/{total_engines} 个工具引擎，累计归并发现 {len(agg.all())} 项风险。")

    # OpenVAS XML 路径收集
    for k, st in stats.items():
        if st.get("xml_path"):
            result.openvas_xml_paths.append(st["xml_path"])

    # 基线/NSE 富化端口回填给端口预探测发现的 host 并输出
    with host_lock:
        # 把 tports 补充到 host_map 保证基线检查过的主机都进入资产库
        for ip, plist in tports.items():
            if ip not in host_map and plist:
                h = HostInfo(ip=ip, status="up", sources=["漏洞扫描目标"])
                for p in plist:
                    h.upsert_port(PortInfo(port=p, state="open", source="connect"))
                host_map[ip] = h
        result.enriched_hosts = list(host_map.values())

    result.findings = agg.all()
    result.raw_finding_count = agg.raw_count
    result.engine_stats = stats
    result.elapsed = time.monotonic() - started
    result.cancelled = cancel_event.is_set()
    if progress_cb:
        progress_cb(100, f"多工具漏洞扫描{'已取消（保留已完成结果）' if result.cancelled else '完成'}：原始命中 {agg.raw_count} 条，跨工具归并后 {len(result.findings)} 项独立风险，耗时 {result.elapsed:.1f} 秒。")
    return result


# ---------------- 报告导入与在线 CVE 详情 ----------------

def import_vulnerability_file(path: str | Path) -> tuple[list[Finding], list[HostInfo], str]:
    """自动识别导入文件类型：OpenVAS/GVM XML、Nmap XML、fscan JSON。返回 (findings, enriched_hosts, kind_label)。"""
    p = Path(path)
    raw_head = p.read_bytes()[:2048]
    text_head = raw_head.decode("utf-8", errors="ignore")

    if "<nmaprun" in text_head or (p.suffix.lower() == ".xml" and b"nmaprun" in raw_head):
        rep = parse_nmap_xml(p, include_down=False)
        findings = extract_nse_findings_from_report(rep, "Nmap NSE")
        for f in findings:
            cur_ev = f.tool_evidence.get("Nmap NSE", "")
            f.tool_evidence["Nmap NSE"] = f"导入自报告文件 {p.name}\n" + cur_ev
        return findings, rep.hosts, f"Nmap XML 报告（提取 {len(findings)} 条 NSE 风险、{len(rep.hosts)} 台在线主机）"

    # OpenVAS XML 特征：<report>、<get_report_response>、nvt 节点
    if p.suffix.lower() == ".xml" or text_head.lstrip().startswith("<"):
        try:
            findings, meta = parse_gvm_report_xml(p)
            hosts: dict[str, HostInfo] = {}
            for f in findings:
                if f.host not in hosts:
                    hosts[f.host] = HostInfo(ip=f.host, status="up", sources=["OpenVAS 报告导入"])
                if f.port:
                    hosts[f.host].upsert_port(PortInfo(port=f.port, protocol=f.protocol, state="open", service=f.service, source="connect"))
            label = f"OpenVAS/GVM XML 报告（导入 {meta['imported']} 条，过滤误报标记 {meta['skipped_false_positive']} 条，涉及 {meta['unique_hosts']} 台主机）"
            return findings, list(hosts.values()), label
        except ET.ParseError as exc:
            raise ValueError(f"XML 文件既不是有效的 Nmap 报告也不是 OpenVAS 报告：{exc}") from exc

    # fscan JSON 特征：scan_time/summary/vulns/ports
    if p.suffix.lower() == ".json":
        data = json.loads(p.read_text(encoding="utf-8"))
        if "summary" in data and any(k in data for k in ("ports", "services", "vulns", "hosts")):
            findings, hosts, summary = parse_fscan_report(p)
            label = f"fscan JSON 报告（漏洞 {summary.get('total_vulns', len(findings))} 条，解析主机 {len(hosts)} 台）"
            return findings, hosts, label

    raise ValueError("无法识别的报告格式。请导入：Nmap XML (-oX)、OpenVAS/GVM XML 报告，或 fscan JSON 报告。")


def query_mitre_cve(cve_id: str) -> dict:
    """从 MITRE 官方 CVE Program API 查询 CVE 详情（带本地缓存，不存任何凭据）。"""
    import urllib.request

    cve = cve_id.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
        raise ValueError(f"无效的 CVE 编号格式：{cve_id}")
    ensure_dirs()
    cache_file = CACHE_DIR / f"{cve}.json"
    if cache_file.is_file():
        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            cached["from_cache"] = True
            return cached
        except Exception:
            pass

    url = f"https://cveawg.mitre.org/api/cve/{cve}"
    req = urllib.request.Request(url, headers={"User-Agent": f"NetScope/{__version__}"})
    # MITRE 属公网 API，urllib 默认走系统代理可达
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    data = json.loads(raw)
    cna = (data.get("containers") or {}).get("cna") or {}
    descs = cna.get("descriptions") or []
    desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), descs[0].get("value", "") if descs else "")
    metrics = list(cna.get("metrics") or [])
    adp = (data.get("containers") or {}).get("adp") or []
    if isinstance(adp, dict):
        adp = [adp]
    for sub in adp:
        if isinstance(sub, dict):
            metrics.extend(sub.get("metrics") or [])
    cvss_score = None
    cvss_vector = ""
    for m in metrics:
        for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
            if key in m and isinstance(m[key], dict):
                cvss_score = m[key].get("baseScore")
                cvss_vector = m[key].get("vectorString", "")
                break
        if cvss_score is not None:
            break
    # CISA 在野利用/KEV 情报（同样位于 MITRE 官方 ADP 容器中）
    kev_flag = False
    kev_note = ""
    for m in metrics:
        other = m.get("other") if isinstance(m, dict) else None
        if isinstance(other, dict):
            otype = str(other.get("type", "")).lower()
            content = other.get("content") or {}
            if otype == "kev":
                kev_flag = True
                kev_note = "已被 CISA 列入 KEV（已知被在野利用漏洞目录）"
            elif otype == "ssvc":
                opts = content.get("options") if isinstance(content, dict) else []
                for opt in (opts or []):
                    if isinstance(opt, dict) and str(opt.get("Exploitation", "")).lower() == "active":
                        kev_flag = True
                        kev_note = "CISA SSVC 情报标记：Exploitation = active（存在在野利用）"

    refs = [r.get("url", "") for r in (cna.get("references") or []) if r.get("url")][:8]
    result = {
        "cve": cve,
        "published": data.get("cveMetadata", {}).get("datePublished", ""),
        "state": data.get("cveMetadata", {}).get("state", ""),
        "cvss": cvss_score,
        "vector": cvss_vector,
        "kev": kev_flag,
        "kev_note": kev_note,
        "description": desc,
        "references": refs,
        "source": "MITRE CVE Program 官方 API (cveawg.mitre.org)",
        "from_cache": False,
    }
    cache_file.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result
