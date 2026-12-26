from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from . import __version__
from .config import HISTORY_DIR, ensure_dirs
from .models import NmapReport
from .nmap_parse import parse_nmap_xml
from .utils import is_admin, is_local_or_private_ip, parse_targets, split_extra_args


@dataclass
class NmapConfig:
    target: str = ""
    preset: str = "quick"
    ports_mode: str = "top"  # default | top | list | all | none
    top_ports: int = 100
    ports: str = ""
    scan_types: list[str] = field(default_factory=list)  # sS, sT, sU, sA, sV, O, sC
    ping_mode: str = "auto"  # auto | Pn | PR | PE | PS
    timing: str = "T3"
    min_rate: int = 0
    max_rate: int = 0
    retries: int = -1
    host_timeout: str = ""
    min_parallelism: int = 0
    max_parallelism: int = 0
    dns: str = "none"  # none | auto | system
    ipv6: bool = False
    unprivileged: bool = False
    reason: bool = True
    verbose: int = 1  # 0, 1 (-v), 2 (-vv)
    version_light: bool = False
    osscan_limit: bool = False
    osscan_guess: bool = False
    traceroute: bool = False
    scripts: str = ""
    script_args: str = ""
    extra_args: str = ""
    stats_every: int = 3


@dataclass
class NmapPreset:
    id: str
    name: str
    description: str
    patch: dict[str, Any]


PRESETS: list[NmapPreset] = [
    NmapPreset(
        "discover",
        "内网主机发现 (-sn)",
        "只做存活发现，不扫端口。管理员/Npcap 允许时使用 ARP，非管理员自动回退 TCP Ping。",
        {"ports_mode": "none", "scan_types": [], "ping_mode": "auto", "timing": "T4", "dns": "none", "scripts": "", "top_ports": 100},
    ),
    NmapPreset(
        "quick",
        "快速 Top 100 端口",
        "最常用的 100 个 TCP 端口，T4 速度，几秒内出结果。",
        {"ports_mode": "top", "top_ports": 100, "scan_types": [], "ping_mode": "auto", "timing": "T4", "dns": "none", "scripts": "", "version_light": False},
    ),
    NmapPreset(
        "top1000",
        "Top 1000 标准扫描",
        "Nmap 频率排序的前 1000 个端口，适合单台或少量主机。",
        {"ports_mode": "top", "top_ports": 1000, "scan_types": [], "ping_mode": "auto", "timing": "T4", "dns": "none", "scripts": ""},
    ),
    NmapPreset(
        "service",
        "服务版本识别 (-sV)",
        "轻量模式 --version-light 探测服务产品与版本号，识别开放服务详情。",
        {"ports_mode": "top", "top_ports": 200, "scan_types": ["sV"], "ping_mode": "auto", "timing": "T4", "dns": "none", "version_light": True, "scripts": ""},
    ),
    NmapPreset(
        "os",
        "操作系统识别 (-O)",
        "TCP/IP 协议栈指纹匹配，需管理员权限和至少一开放一关闭端口，开启 osscan-limit 加速。",
        {"ports_mode": "top", "top_ports": 100, "scan_types": ["O"], "osscan_limit": True, "osscan_guess": True, "ping_mode": "auto", "timing": "T4", "dns": "none", "scripts": ""},
    ),
    NmapPreset(
        "lan_profile",
        "内网主机综合画像",
        "Top 200 端口 + 轻量服务版本 + 安全只读 NSE（SMB OS、NetBIOS、HTTP 标题、SSH 指纹）+ OS 识别。",
        {
            "ports_mode": "top",
            "top_ports": 200,
            "scan_types": ["sV", "O"],
            "osscan_limit": True,
            "osscan_guess": False,
            "version_light": True,
            "ping_mode": "auto",
            "timing": "T4",
            "dns": "none",
            "scripts": "smb-os-discovery,nbstat,http-title,http-server-header,ssh-hostkey,ssl-cert",
        },
    ),
    NmapPreset(
        "web",
        "Web / 摄像头 / 路由探测",
        "常见 Web 管理端口 + HTTP 标题/Header/SSL 证书脚本，适合查路由器后台、NAS、摄像头与内网服务。",
        {
            "ports_mode": "list",
            "ports": "80,443,8000,8008,8080,8081,8443,8888,9000,9090,5000,7001",
            "scan_types": ["sV"],
            "version_light": True,
            "ping_mode": "Pn",
            "timing": "T4",
            "dns": "none",
            "scripts": "http-title,http-headers,http-server-header,ssl-cert",
        },
    ),
    NmapPreset(
        "full_tcp",
        "全端口快速扫描 (1-65535)",
        "-p- 全 TCP 端口配合较高速率；仅建议对单台已授权主机使用。",
        {"ports_mode": "all", "scan_types": [], "ping_mode": "Pn", "timing": "T4", "min_rate": 1000, "dns": "none", "scripts": ""},
    ),
    NmapPreset("custom", "自定义参数", "完全自由组合下方选项和附加参数。", {}),
]


PRESET_MAP = {p.id: p for p in PRESETS}


def apply_preset(preset_id: str, base: NmapConfig | None = None) -> NmapConfig:
    cfg = replace(base) if base is not None else NmapConfig()
    if base is None:
        cfg = NmapConfig()
    preset = PRESET_MAP.get(preset_id)
    if preset and preset.id != "custom":
        # 先重置预设相关字段，再套用补丁，避免上一个预设残留
        defaults = NmapConfig()
        for field_name in (
            "ports_mode", "top_ports", "ports", "scan_types", "ping_mode", "timing",
            "min_rate", "max_rate", "retries", "host_timeout", "min_parallelism", "max_parallelism",
            "dns", "unprivileged", "version_light", "osscan_limit", "osscan_guess", "scripts", "extra_args",
        ):
            val = getattr(defaults, field_name)
            setattr(cfg, field_name, list(val) if isinstance(val, list) else val)
        for k, v in preset.patch.items():
            setattr(cfg, k, list(v) if isinstance(v, list) else v)
    cfg.preset = preset_id
    return cfg


@dataclass
class NseScript:
    id: str
    filename: str
    categories: list[str]


_CATALOG_CACHE: dict[str, list[NseScript]] = {}


def load_nse_catalog(nmap_path: str) -> list[NseScript]:
    scripts_dir = Path(nmap_path).resolve().parent / "scripts" if nmap_path else Path()
    db_file = scripts_dir / "script.db"
    key = str(db_file)
    if key in _CATALOG_CACHE:
        return _CATALOG_CACHE[key]
    catalog: list[NseScript] = []
    if db_file.is_file():
        try:
            text = db_file.read_text(encoding="utf-8", errors="ignore")
            pattern = re.compile(r'Entry\s*\{\s*filename\s*=\s*"([^"]+)"\s*,\s*categories\s*=\s*\{([^}]*)\}')
            for fname, cat_block in pattern.findall(text):
                cats = re.findall(r'"([^"]+)"', cat_block)
                sid = fname[:-4] if fname.endswith(".nse") else fname
                catalog.append(NseScript(id=sid, filename=fname, categories=sorted(set(cats))))
        except OSError:
            pass
    catalog.sort(key=lambda s: s.id)
    _CATALOG_CACHE[key] = catalog
    return catalog


def nse_categories(nmap_path: str) -> list[str]:
    cats: set[str] = set()
    for s in load_nse_catalog(nmap_path):
        cats.update(s.categories)
    return sorted(cats)


RISKY_SCRIPT_CATEGORIES = {"brute", "dos", "exploit", "intrusive", "fuzzer"}
CAUTION_SCRIPT_CATEGORIES = {"auth", "vuln", "external", "broadcast"}


def build_nmap_args(cfg: NmapConfig, xml_path: str = "") -> list[str]:
    target = (cfg.target or "").strip()
    if not target:
        raise ValueError("Nmap 目标不能为空。")
    target_tokens = [t for t in re.split(r"[\s,，;；]+", target) if t]
    if not target_tokens:
        raise ValueError("未解析到有效的 Nmap 目标。")

    args: list[str] = []
    if cfg.ipv6:
        args.append("-6")
    if cfg.unprivileged:
        args.append("--unprivileged")

    if cfg.ping_mode == "Pn":
        args.append("-Pn")
    elif cfg.ping_mode == "PR":
        args.append("-PR")
    elif cfg.ping_mode == "PE":
        args.append("-PE")
    elif cfg.ping_mode == "PS":
        args.append("-PS80,443,445,3389")

    if cfg.dns == "none":
        args.append("-n")
    elif cfg.dns == "system":
        args.append("--system-dns")

    timing = re.sub(r"^[-]?[Tt]", "", str(cfg.timing).strip())
    if timing not in ("0", "1", "2", "3", "4", "5"):
        raise ValueError(f"无效的时序模板：{cfg.timing}")
    args.append(f"-T{timing}")

    is_sn = cfg.ports_mode == "none"
    if is_sn:
        args.append("-sn")
    else:
        techniques = [t for t in cfg.scan_types if t in ("sS", "sT", "sA")]
        if len(techniques) > 1:
            raise ValueError("TCP 扫描技术 -sS / -sT / -sA 互斥，请只选一种（或选自动）。")
        for t in techniques:
            args.append(f"-{t}")
        if "sU" in cfg.scan_types:
            args.append("-sU")
        if "sV" in cfg.scan_types:
            args.append("-sV")
            if cfg.version_light:
                args.append("--version-light")
        if "O" in cfg.scan_types:
            args.append("-O")
            if cfg.osscan_limit:
                args.append("--osscan-limit")
            if cfg.osscan_guess:
                args.append("--osscan-guess")
        if "sC" in cfg.scan_types:
            args.append("-sC")

        if cfg.ports_mode == "top":
            tp = max(1, min(int(cfg.top_ports or 100), 65535))
            args.extend(["--top-ports", str(tp)])
        elif cfg.ports_mode == "list":
            ptext = (cfg.ports or "").strip()
            if not ptext:
                raise ValueError("自定义端口模式需要填写端口，如 22,80,443 或 1-1024。")
            args.extend(["-p", ptext])
        elif cfg.ports_mode == "all":
            args.append("-p-")

    if cfg.traceroute and not is_sn:
        args.append("--traceroute")
    if cfg.reason:
        args.append("--reason")
    if cfg.verbose == 1:
        args.append("-v")
    elif cfg.verbose >= 2:
        args.append("-vv")

    if cfg.min_rate and int(cfg.min_rate) > 0:
        args.extend(["--min-rate", str(int(cfg.min_rate))])
    if cfg.max_rate and int(cfg.max_rate) > 0:
        args.extend(["--max-rate", str(int(cfg.max_rate))])
    if cfg.retries is not None and int(cfg.retries) >= 0:
        args.extend(["--max-retries", str(int(cfg.retries))])
    if cfg.host_timeout.strip():
        ht = cfg.host_timeout.strip()
        if not re.fullmatch(r"\d+(?:\.\d+)?(?:ms|s|m)?", ht):
            raise ValueError("主机超时格式无效，请用如 5s、500ms 的格式。")
        args.extend(["--host-timeout", ht])
    if cfg.min_parallelism and int(cfg.min_parallelism) > 0:
        args.extend(["--min-parallelism", str(int(cfg.min_parallelism))])
    if cfg.max_parallelism and int(cfg.max_parallelism) > 0:
        args.extend(["--max-parallelism", str(int(cfg.max_parallelism))])

    if cfg.scripts.strip() and not is_sn:
        sval = cfg.scripts.strip()
        if "\n" in sval or "\r" in sval:
            raise ValueError("NSE 脚本参数不能包含换行。")
        args.extend(["--script", sval])
    if cfg.script_args.strip() and not is_sn:
        if "\n" in cfg.script_args or "\r" in cfg.script_args:
            raise ValueError("script-args 不能包含换行。")
        args.extend(["--script-args", cfg.script_args.strip()])

    extra = split_extra_args(cfg.extra_args)
    forbidden_output = {"-ox", "-on", "-og", "-oa", "-os"}
    for item in extra:
        if item.lower() in forbidden_output:
            raise ValueError("请在界面中使用导出功能保存结果，不要在附加参数里重复指定 -oX/-oN/-oG/-oA 输出文件。")
    args.extend(extra)

    if cfg.stats_every and int(cfg.stats_every) >= 1:
        args.extend(["--stats-every", f"{int(cfg.stats_every)}s"])
    if xml_path:
        args.extend(["-oX", str(xml_path)])

    args.extend(target_tokens)
    return args


def assess_nmap_risks(cfg: NmapConfig, nmap_path: str = "", admin_flag: bool | None = None) -> tuple[list[tuple[str, str]], bool]:
    admin_flag = is_admin() if admin_flag is None else admin_flag
    messages: list[tuple[str, str]] = []
    strong_confirm = False

    try:
        targets = parse_targets(cfg.target, max_hosts=100000)
    except ValueError:
        targets = []
    if targets:
        public_ips = []
        import ipaddress

        for t in targets[:2048]:
            try:
                ipaddress.ip_address(t)
                if not is_local_or_private_ip(t):
                    public_ips.append(t)
            except ValueError:
                # 域名解析结果交给提示说明，不在这里强制同步 DNS
                public_ips.append(t)
        if public_ips:
            messages.append(("warn", f"目标包含公网地址/域名（示例：{', '.join(public_ips[:3])}）。请确认你对这些目标具有明确扫描授权。"))
            strong_confirm = True
        private_like = [t for t in targets if is_local_or_private_ip(t)]
        if len(targets) >= 1024:
            messages.append(("warn", f"单次目标数量较大（约 {len(targets)} 个），可能占用较多网络与系统资源，建议分批扫描。"))
        if targets and len(private_like) < len(targets):
            pass

    if cfg.ports_mode == "all":
        est_hosts = max(1, len(targets))
        if est_hosts > 16:
            messages.append(("danger", f"对 {est_hosts} 台主机扫描全部 65535 端口会产生大量流量（理论约 {est_hosts * 65535:,} 次探测）。"))
            strong_confirm = True
        elif "sU" in cfg.scan_types:
            messages.append(("danger", "UDP 全端口 -p- -sU 扫描极慢且流量巨大，强烈建议缩小端口范围。"))
            strong_confirm = True

    if str(cfg.timing).endswith("5"):
        messages.append(("danger", "T5（Insane）时序非常激进，可能触发 IDS/IPS 或漏报端口。"))
        strong_confirm = True
    if int(cfg.min_rate or 0) >= 2000:
        messages.append(("danger", f"--min-rate {cfg.min_rate} 发包速率较高，请注意目标网络承载能力。"))
        strong_confirm = True

    if not admin_flag:
        if any(t in cfg.scan_types for t in ("sS", "sA")) or "O" in cfg.scan_types or cfg.ping_mode == "PR":
            messages.append(("info", "当前为普通用户权限：SYN (-sS)、ACK (-sA)、ARP Ping (-PR) 和 OS (-O) 可能失败或被 Nmap 降级，可点击右上角“管理员运行”。"))

    # NSE 类别风险检查（nmap_path 为空时也回退查找本地 script.db 或脚本名边界匹配）
    from .utils import find_nmap

    resolved_nmap = nmap_path or find_nmap()
    catalog = load_nse_catalog(resolved_nmap) if resolved_nmap else []
    by_id = {s.id: s for s in catalog}
    cats_present = nse_categories(resolved_nmap) if resolved_nmap else []
    script_tokens = [t.strip() for t in re.split(r"[,\s]+", cfg.scripts or "") if t.strip()]
    if "sC" in cfg.scan_types:
        messages.append(("info", "-sC 会运行 default 类别脚本（多数只读安全，但部分会执行认证尝试/目录爆破类探测如 http-enum 非 default，总体风险较低）。"))

    risky_found: set[str] = set()
    caution_found: set[str] = set()
    for token in script_tokens:
        # 去掉 + 前缀和 script 参数后缀
        base = token.lstrip("+").split("{", 1)[0]
        member_cats: set[str] = set()
        if base in cats_present:
            member_cats.add(base)
        elif base in by_id:
            member_cats.update(by_id[base].categories)
        elif base not in ("default", "all"):
            # 按名称词边界兜底（兼容未收录的新脚本与通配符）
            for rc in RISKY_SCRIPT_CATEGORIES:
                if re.search(rf"(?:^|[-_]){re.escape(rc)}(?:$|[-_])", base):
                    risky_found.add(rc)
            if "*" in base and not (risky_found & RISKY_SCRIPT_CATEGORIES):
                caution_found.add(f"通配符 {base}")
            continue
        risky_found.update(member_cats & RISKY_SCRIPT_CATEGORIES)
        caution_found.update(member_cats & CAUTION_SCRIPT_CATEGORIES)

    if risky_found:
        messages.append(("danger", f"NSE 脚本包含高风险类别：{', '.join(sorted(risky_found))}。可能执行弱口令尝试、漏洞利用触发或拒绝服务测试，请仅在明确授权环境运行。"))
        strong_confirm = True
    elif caution_found:
        messages.append(("warn", f"NSE 脚本包含需注意的类别/模式：{', '.join(sorted(caution_found))}（可能包含认证探测或主动外联查询）。"))

    return messages, strong_confirm


def format_command_preview(nmap_path: str, args: list[str]) -> str:
    import subprocess

    exe = nmap_path or "nmap.exe"
    return subprocess.list2cmdline([exe, *args])


def save_scan_history(report: NmapReport, xml_text: str, limit: int = 50) -> Path | None:
    if not xml_text.strip():
        return None
    ensure_dirs()
    stamp = __import__("datetime").datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:19]
    xml_file = HISTORY_DIR / f"scan_{stamp}.xml"
    meta_file = HISTORY_DIR / f"scan_{stamp}.json"
    try:
        xml_file.write_text(xml_text, encoding="utf-8")
        meta = {
            "xml_file": str(xml_file),
            "time": report.end or report.start or stamp,
            "command": report.command,
            "host_count": len(report.hosts),
            "total_records": report.total_records,
            "summary": report.summary,
            "saved_by": f"NetScope {__version__}",
        }
        meta_file.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

        metas = sorted(HISTORY_DIR.glob("scan_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in metas[max(1, limit) :]:
            try:
                data = json.loads(old.read_text(encoding="utf-8"))
                old_xml = Path(data.get("xml_file", ""))
                if old_xml.parent.resolve() == HISTORY_DIR.resolve() and old_xml.is_file():
                    old_xml.unlink()
            except Exception:
                pass
            old.unlink(missing_ok=True)
        return meta_file
    except OSError:
        return None


def list_scan_history() -> list[dict[str, Any]]:
    if not HISTORY_DIR.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for meta_file in sorted(HISTORY_DIR.glob("scan_*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
            data["meta_file"] = str(meta_file)
            if Path(data.get("xml_file", "")).is_file():
                items.append(data)
        except Exception:
            continue
    return items


def load_history_report(meta: dict[str, Any]) -> NmapReport:
    return parse_nmap_xml(meta["xml_file"], include_down=False)
