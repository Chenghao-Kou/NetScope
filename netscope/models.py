"""NetScope 核心数据模型（纯 dataclass，不依赖 Qt，可在后端与测试中独立使用）。

包含端口（PortInfo）、主机（HostInfo）、连接（ConnectionInfo）、接口（InterfaceInfo）、Nmap 报告（NmapReport）
与统一漏洞发现（Finding）。merge() 方法负责把不同来源的信息按优先级与安全规则合并到已有对象上。
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field, fields
from typing import Any


@dataclass
class PortInfo:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    extra_info: str = ""
    banner: str = ""
    reason: str = ""
    latency_ms: float | None = None
    scripts: dict[str, str] = field(default_factory=dict)
    cpe: list[str] = field(default_factory=list)
    source: str = ""

    @property
    def version_text(self) -> str:
        parts = [p for p in (self.product, self.version, self.extra_info) if p]
        if parts:
            return " ".join(parts)
        return self.banner or self.service or ""

    def key(self) -> tuple[int, str]:
        return (self.port, self.protocol.lower())

    def merge(self, other: "PortInfo") -> "PortInfo":
        state_rank = {"open": 4, "open|filtered": 3, "filtered": 2, "closed": 1}
        if state_rank.get(other.state, 0) >= state_rank.get(self.state, 0):
            self.state = other.state
        # 指纹来源优先级：Nmap 服务识别 > 原生 TLS/HTTP 握手解析 > fscan 猜测 > 纯端口连接
        rank_map = {"nmap": 5, "baseline": 4, "tls": 4, "fscan": 3, "connect": 2, "": 2}
        r_new = rank_map.get(other.source, 3)
        r_cur = rank_map.get(self.source, 2)
        if other.source and r_new > r_cur:
            self.source = other.source
            for name in ("service", "product", "version", "extra_info", "banner"):
                new_val = getattr(other, name)
                if new_val:
                    setattr(self, name, new_val)
        else:
            for name in ("service", "product", "version", "extra_info", "reason"):
                new_val = getattr(other, name)
                if new_val and not getattr(self, name):
                    setattr(self, name, new_val)
            if other.banner and (not self.banner or (r_new >= r_cur and len(other.banner) > len(self.banner) and len(other.banner) < 300)):
                self.banner = other.banner
        if other.latency_ms is not None and (self.latency_ms is None or r_new >= r_cur):
            self.latency_ms = other.latency_ms
        self.scripts.update(other.scripts)
        for item in other.cpe:
            if item and item not in self.cpe:
                self.cpe.append(item)
        return self


@dataclass
class HostInfo:
    ip: str
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    status: str = "up"
    latency_ms: float | None = None
    ttl: int | None = None
    os_name: str = ""
    os_accuracy: int | None = None
    os_confidence: int = 0
    os_family: str = ""
    device_type: str = ""
    os_evidence: list[str] = field(default_factory=list)
    ports: list[PortInfo] = field(default_factory=list)
    filtered_summary: str = ""
    netbios_names: list[str] = field(default_factory=list)
    netbios_server: bool = False
    workgroup: str = ""
    mdns_info: str = ""
    upnp_server: str = ""
    upnp_location: str = ""
    upnp_st: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)
    last_seen: float = field(default_factory=time.time)
    aliases: list[str] = field(default_factory=list)
    upnp_details: dict[str, str] = field(default_factory=dict)

    def open_ports(self) -> list[PortInfo]:
        return sorted(
            [p for p in self.ports if p.state.startswith("open")],
            key=lambda p: (p.protocol != "tcp", p.port),
        )

    def open_port_numbers(self) -> list[int]:
        return [p.port for p in self.open_ports() if p.protocol.lower() == "tcp"]

    def upsert_port(self, port: PortInfo) -> None:
        for idx, current in enumerate(self.ports):
            if current.key() == port.key():
                self.ports[idx] = current.merge(port)
                return
        self.ports.append(port)

    def merge(self, other: "HostInfo") -> "HostInfo":
        for name in ("mac", "vendor", "hostname", "workgroup", "upnp_server", "upnp_location", "filtered_summary", "mdns_info"):
            new_val = getattr(other, name)
            if new_val and not getattr(self, name):
                setattr(self, name, new_val)
        if other.netbios_server:
            self.netbios_server = True
        if other.status == "up":
            self.status = "up"
            self.last_seen = max(self.last_seen, other.last_seen)
        if other.latency_ms is not None and (self.latency_ms is None or other.latency_ms < self.latency_ms):
            self.latency_ms = other.latency_ms
        if other.ttl is not None:
            self.ttl = other.ttl

        # Nmap -O 精确指纹优先于启发式推测；Nmap 之间按 accuracy 取高值。
        if other.os_name and "证据不足" not in other.os_name:
            replace = False
            if other.os_accuracy is not None:
                replace = self.os_accuracy is None or other.os_accuracy >= self.os_accuracy
            elif self.os_accuracy is None:
                replace = not self.os_name or other.os_confidence >= self.os_confidence
            if replace:
                self.os_name = other.os_name
                self.os_accuracy = other.os_accuracy
                self.os_confidence = other.os_confidence
                if other.os_family:
                    self.os_family = other.os_family
                if other.device_type:
                    self.device_type = other.device_type

        for k, v in other.upnp_details.items():
            if v and (k not in self.upnp_details or not self.upnp_details[k]):
                self.upnp_details[k] = v
        if other.hostname and other.hostname not in self.aliases:
            self.aliases.append(other.hostname)
        for name in ("os_evidence", "netbios_names", "sources", "aliases"):
            target: list[str] = getattr(self, name)
            for item in getattr(other, name):
                if item and item not in target:
                    target.append(item)
        for port in other.ports:
            self.upsert_port(port)
        self.scripts.update(other.scripts)
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HostInfo":
        port_fields = {f.name for f in fields(PortInfo)}
        raw_ports = data.get("ports", []) or []
        ports = [PortInfo(**{k: v for k, v in p.items() if k in port_fields}) for p in raw_ports if isinstance(p, dict)]
        host_fields = {f.name for f in fields(cls)} - {"ports"}
        kwargs = {k: v for k, v in data.items() if k in host_fields}
        obj = cls(**kwargs)
        obj.ports = ports
        return obj


@dataclass
class ConnectionInfo:
    protocol: str
    family: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    status: str
    pid: int | None = None
    process_name: str = ""
    process_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InterfaceInfo:
    name: str
    description: str = ""
    is_up: bool = True
    mtu: int = 0
    speed_mbps: int = 0
    mac: str = ""
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    netmasks: list[str] = field(default_factory=list)
    gateway: str = ""
    dns: list[str] = field(default_factory=list)
    dhcp: str = ""
    bytes_sent: int = 0
    bytes_recv: int = 0
    packets_sent: int = 0
    packets_recv: int = 0
    up_rate: float = 0.0
    down_rate: float = 0.0
    is_virtual: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NmapReport:
    hosts: list[HostInfo] = field(default_factory=list)
    command: str = ""
    start: str = ""
    end: str = ""
    summary: str = ""
    version: str = ""
    total_records: int = 0
    down_records: int = 0
    raw_xml_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
SEVERITY_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示"}


def normalize_severity(value: str | float | None) -> str:
    if isinstance(value, (int, float)):
        v = float(value)
        if v >= 9.0:
            return "critical"
        if v >= 7.0:
            return "high"
        if v >= 4.0:
            return "medium"
        if v > 0:
            return "low"
        return "info"
    s = str(value or "").strip().lower()
    mapping = {
        "critical": "critical", "严重": "critical", "crit": "critical",
        "high": "high", "高": "high", "高危": "high",
        "medium": "medium", "中": "medium", "中危": "medium", "moderate": "medium",
        "low": "low", "低": "low", "低危": "low",
        "info": "info", "informational": "info", "提示": "info", "log": "info", "none": "info",
    }
    return mapping.get(s, "medium")


def compute_canonical(tool: str, rule_id: str, title: str, cve_ids: list[str] | None = None) -> str:
    """生成跨工具关联的漏洞家族规范键 canonical。

    规则：有 CVE 编号时取排序后首个 CVE（cve:CVE-xxxx-xxxxx）；无 CVE 时按标题与规则 ID 的关键词组合
    映射到常见漏洞家族（如 Redis 未授权、FTP 匿名、TLS 旧协议等），使不同工具的措辞差异收敛到同一键。
    """
    import re

    if cve_ids:
        first_cve = sorted(cve_ids)[0].upper()
        return f"cve:{first_cve}"
    text = f"{title} {rule_id}".lower()
    pairs = [
        (("redis", "unauthor"), "exposure:redis-unauth"),
        (("redis", "未授权"), "exposure:redis-unauth"),
        (("memcached", "unauthor"), "exposure:memcached-unauth"),
        (("memcached", "未授权"), "exposure:memcached-unauth"),
        (("elasticsearch", "unauthor"), "exposure:elasticsearch-unauth"),
        (("elasticsearch", "未授权"), "exposure:elasticsearch-unauth"),
        (("docker", "unauthor"), "exposure:docker-api-unauth"),
        (("docker", "未授权"), "exposure:docker-api-unauth"),
        (("zookeeper",), "exposure:zookeeper-4lw"),
        (("anonymous", "ftp"), "ftp:anonymous-login"),
        (("ftp", "匿名"), "ftp:anonymous-login"),
        (("ftp-anon",), "ftp:anonymous-login"),
        (("tls", "1.0"), "tls:deprecated-protocol"),
        (("tls", "1.1"), "tls:deprecated-protocol"),
        (("deprecated", "protocol"), "tls:deprecated-protocol"),
        (("ssl-poodle",), "tls:poodle"),
        (("heartbleed",), "tls:heartbleed"),
        (("ms17-010",), "smb:ms17-010"),
        (("ms17_010",), "smb:ms17-010"),
        (("ms17", "010"), "smb:ms17-010"),
        (("self-signed",), "tls:self-signed-cert"),
        (("self signed",), "tls:self-signed-cert"),
        (("expired", "cert"), "tls:expired-cert"),
        (("security header",), "http:security-headers"),
        (("security-headers",), "http:security-headers"),
        (("http-trace",), "http:trace-method"),
        (("trace method",), "http:trace-method"),
        (("trace 方法",), "http:trace-method"),
        (("telnet", "明文"), "service:cleartext-telnet"),
    ]
    for needles, key in pairs:
        if all(n in text for n in needles):
            return key
    clean_rule = re.sub(r"[^a-z0-9]+", "-", (rule_id or "").lower()).strip("-")
    if clean_rule and not clean_rule.startswith(("cve", "poc")):
        return f"rule:{clean_rule}"
    import hashlib

    h = hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]
    return f"title:{h}"


@dataclass
class Finding:
    """统一漏洞与风险发现模型（所有扫描引擎与导入报告的通用输出格式）。

    关键字段：
        canonical: 漏洞家族规范标识（如 cve:CVE-2021-41773、exposure:redis-unauth），跨工具去重的核心依据；
        uid: 实例唯一键，由 host + port + protocol + canonical 哈希生成，同端口同风险在不同工具间共享同一 uid；
        tools / tool_evidence: 报告该风险的工具名称列表与各自独立的原始证据（合并时分别保存）；
        cross_validated: 是否已被 >=2 个独立工具交叉确认（True 时置信度提升）；
        status: 处置状态 open（待处理）/ ignored（已知忽略，重扫仍保持忽略）/ resolved（已修复，重扫复现会自动改回 open）。
    """

    host: str
    port: int = 0
    protocol: str = "tcp"
    title: str = ""
    severity: str = "medium"
    canonical: str = ""
    rule_id: str = ""
    cvss: float | None = None
    service: str = ""
    cve_ids: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    tool_evidence: dict[str, str] = field(default_factory=dict)
    description: str = ""
    remediation: str = ""
    confidence: str = "确认"
    status: str = "open"  # open | ignored | resolved
    references: list[str] = field(default_factory=list)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    uid: str = ""

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        if not self.canonical:
            self.canonical = compute_canonical(self.tools[0] if self.tools else "", self.rule_id, self.title, self.cve_ids)
        if not self.uid:
            import hashlib

            key = f"{self.host}|{self.port}|{self.protocol.lower()}|{self.canonical}"
            self.uid = "F-" + hashlib.sha1(key.encode("utf-8")).hexdigest()[:14]

    @property
    def cross_validated(self) -> bool:
        return len(self.tools) >= 2

    def upsert_from(self, other: "Finding") -> "Finding":
        for t in other.tools:
            if t and t not in self.tools:
                self.tools.append(t)
        for t, ev in other.tool_evidence.items():
            if ev:
                if t in self.tool_evidence and ev[:80] not in self.tool_evidence[t]:
                    self.tool_evidence[t] = (self.tool_evidence[t] + "\n\n--- 新一轮/交叉证据 ---\n" + ev)[-5000:]
                else:
                    self.tool_evidence[t] = ev[:5000]
        if SEVERITY_ORDER.get(other.severity, 0) > SEVERITY_ORDER.get(self.severity, 0):
            self.severity = other.severity
        if other.cvss is not None and (self.cvss is None or other.cvss > self.cvss):
            self.cvss = other.cvss
        for cid in other.cve_ids:
            if cid and cid.upper() not in [c.upper() for c in self.cve_ids]:
                self.cve_ids.append(cid.upper())
        for ref in other.references:
            if ref and ref not in self.references:
                self.references.append(ref)
        if other.description and (not self.description or len(other.description) > len(self.description)):
            self.description = other.description[:4000]
        if other.remediation and (not self.remediation or (len(other.remediation) < 800 and len(self.remediation) > 1400)):
            self.remediation = other.remediation[:2500]
        if other.service and not self.service:
            self.service = other.service
        if other.title and (not self.title or len(self.title) < len(other.title) and other.cvss is not None):
            self.title = other.title[:200]
        if other.confidence and ("确认" in other.confidence):
            if "版本" not in self.confidence or "PoC" not in other.confidence:
                self.confidence = other.confidence
        self.last_seen = max(self.last_seen, other.last_seen)
        # status 保留用户标记（ignored / resolved 不因为新扫描自动改回 open，除非用户手动重新打开）
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in names})
