from __future__ import annotations

import concurrent.futures as futures
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .models import PortInfo

FALLBACK_SERVICES = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    67: "dhcps",
    68: "dhcpc",
    69: "tftp",
    80: "http",
    110: "pop3",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    179: "bgp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    500: "isakmp",
    514: "syslog",
    515: "printer",
    548: "afp",
    554: "rtsp",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "ms-sql-s",
    1434: "ms-sql-m",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    1900: "upnp",
    2049: "nfs",
    2375: "docker",
    2376: "docker-ssl",
    2483: "oracle-tns",
    3000: "http-alt",
    3306: "mysql",
    3389: "ms-wbt-server",
    3478: "stun",
    4444: "krb524",
    5000: "http-alt",
    5060: "sip",
    5353: "mdns",
    5432: "postgresql",
    5555: "adb",
    5601: "kibana",
    5672: "amqp",
    5900: "vnc",
    6379: "redis",
    6443: "https-alt",
    7000: "afpovertcp",
    7001: "weblogic",
    8000: "http-alt",
    8008: "http",
    8080: "http-proxy",
    8081: "http-alt",
    8086: "influxdb",
    8088: "http",
    8443: "https-alt",
    8728: "mikrotik-api",
    8888: "http-alt",
    9000: "http-alt",
    9090: "http-alt",
    9100: "jetdirect",
    9200: "elasticsearch",
    9300: "elasticsearch",
    9443: "https-alt",
    10250: "kubelet",
    11211: "memcached",
    15672: "rabbitmq-mgmt",
    27017: "mongodb",
    27018: "mongodb",
    28017: "mongodb-http",
    32400: "plex",
    50000: "sap",
    62078: "iphone-sync",
}

TOP_TCP_PORTS = [
    80, 443, 22, 21, 23, 25, 53, 135, 139, 445, 3389, 8080, 8443, 8000, 3306, 5432,
    6379, 27017, 139, 445, 135, 139, 1433, 1521, 5900, 161, 162, 123, 137, 69,
    110, 143, 993, 995, 465, 587, 111, 2049, 873, 389, 636, 512, 513, 514,
    515, 631, 9100, 548, 554, 5060, 5061, 500, 4500, 1723, 1194, 51820, 179,
    1900, 5353, 5355, 5357, 5000, 8008, 8009, 8010, 8081, 8082, 8086, 8088, 8090,
    8161, 8181, 8222, 8333, 8888, 9000, 9001, 9002, 9003, 9042, 9090, 9091, 9092,
    9200, 9300, 9443, 9418, 10000, 10250, 11211, 15672, 25565, 27018, 32400, 49152,
    8291, 8728, 8729, 5555, 5037, 5554, 62078, 62079, 49153, 49154, 49155, 49156, 49157,
]


@dataclass
class PortScanResult:
    target: str
    open_ports: list[PortInfo] = field(default_factory=list)
    tested: int = 0
    elapsed: float = 0.0
    cancelled: bool = False


class ServiceDatabase:
    def __init__(self, nmap_path: str = "") -> None:
        self.nmap_path = nmap_path
        self._loaded = False
        self._map: dict[tuple[int, str], str] = {}
        self._top: dict[str, list[int]] = {"tcp": [], "udp": []}

    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        candidates: list[Path] = []
        if self.nmap_path:
            candidates.append(Path(self.nmap_path).resolve().parent / "nmap-services")
        else:
            # 未显式指定 Nmap 路径时，优先定位随包 Nmap（便携包在干净系统上没有 C:\Program Files (x86)\Nmap）
            try:
                from .utils import find_nmap

                found_nmap = find_nmap("")
                if found_nmap:
                    candidates.append(Path(found_nmap).resolve().parent / "nmap-services")
            except Exception:
                pass
        candidates.extend([Path(r"C:\Program Files (x86)\Nmap\nmap-services"), Path(r"C:\Program Files\Nmap\nmap-services")])
        svc_file = next((p for p in candidates if p.is_file()), None)
        if svc_file is not None:
            try:
                for line in svc_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split()
                    if len(parts) < 2 or "/" not in parts[1]:
                        continue
                    service, port_proto = parts[0], parts[1]
                    port_s, proto = port_proto.split("/", 1)
                    if not port_s.isdigit():
                        continue
                    port = int(port_s)
                    proto = proto.lower()
                    if (port, proto) not in self._map and port > 0:
                        self._map[(port, proto)] = service
                        self._top.setdefault(proto, []).append(port)
            except OSError:
                pass

        # 一次性把操作系统自带 services 文件解析进内存字典。
        # 严禁在 service_name() 中调用 socket.getservbyport()：
        # 该 API 在 Windows 底层走 WSALookupServiceNext + ReadFile 线性扫描 services 文件，
        # 实测未命中高端口平均约 2.47ms/次，若循环处理数万个端口会在主线程阻塞数分钟（v1.2.0 卡死根因）。
        sysroot = os.environ.get("SystemRoot", r"C:\Windows")
        etc_candidates = [
            Path(sysroot) / "System32" / "drivers" / "etc" / "services",
            Path("/etc/services"),
        ]
        for etc_file in etc_candidates:
            if not etc_file.is_file():
                continue
            try:
                for raw in etc_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = raw.split("#", 1)[0].strip()
                    if not line:
                        continue
                    parts = line.split()
                    if len(parts) < 2 or "/" not in parts[1]:
                        continue
                    port_s, proto = parts[1].split("/", 1)
                    if not port_s.isdigit():
                        continue
                    port = int(port_s)
                    proto = proto.lower()
                    if 1 <= port <= 65535 and (port, proto) not in self._map:
                        self._map[(port, proto)] = parts[0]
            except OSError:
                pass
            break

        for port, service in FALLBACK_SERVICES.items():
            self._map.setdefault((port, "tcp"), service)
            self._map.setdefault((port, "udp"), service)

    def service_name(self, port: int, protocol: str = "tcp") -> str:
        """纯内存 O(1) 查询端口服务名（含未命中返回空串），绝不做任何系统级 socket 查询。"""

        self._load()
        return self._map.get((int(port), protocol.lower()), "")

    def top_ports(self, count: int, protocol: str = "tcp") -> list[int]:
        self._load()
        proto = protocol.lower()
        ordered = list(self._top.get(proto, []))
        if not ordered:
            ordered = list(dict.fromkeys(TOP_TCP_PORTS))
        if count <= 0:
            return ordered
        result = ordered[:count]
        if len(result) < count:
            for p in TOP_TCP_PORTS:
                if p not in result:
                    result.append(p)
                    if len(result) >= count:
                        break
        return result[:count]


SERVICE_DB = ServiceDatabase()


def configure_service_db(nmap_path: str) -> None:
    SERVICE_DB.nmap_path = nmap_path
    SERVICE_DB._loaded = False


def _clean_banner(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="ignore").strip()
    text = "".join(ch if ch.isprintable() or ch in "\r\n\t" else " " for ch in text)
    return re.sub(r"[ \t]+", " ", text).strip()[:240]


def _http_probe(active: socket.socket, host: str) -> tuple[str, str]:
    req = f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NetScope/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    active.settimeout(1.2)
    try:
        active.sendall(req.encode("ascii", errors="ignore"))
    except OSError:
        return "", ""
    chunks: list[bytes] = []
    total = 0
    try:
        while total < 4096:
            block = active.recv(2048)
            if not block:
                break
            chunks.append(block)
            total += len(block)
            if b"</title>" in b"".join(chunks).lower() or b"\r\n\r\n" in chunks[0] and total > 1024:
                break
    except OSError:
        pass
    raw = b"".join(chunks)
    if not raw:
        return "", ""
    text = raw.decode("utf-8", errors="ignore")
    first_line = text.splitlines()[0][:80] if text.splitlines() else ""
    sm = re.search(r"^Server:\s*([^\r\n]+)", text, re.I | re.M)
    tm = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    title = re.sub(r"\s+", " ", tm.group(1)).strip()[:80] if tm else ""
    parts = [p for p in (first_line, f"Server: {sm.group(1).strip()}" if sm else "", f"Title: {title}" if title else "") if p]
    extra = sm.group(1).strip() if sm else ""
    return " | ".join(parts)[:200], extra


def _rdp_probe(active: socket.socket) -> str:
    # RDP Negotiation Request: TLS + CredSSP (NLA)
    req = bytes.fromhex("030000130ee000000000000100080003000000")
    active.settimeout(1.0)
    try:
        active.sendall(req)
        resp = active.recv(64)
    except OSError:
        return ""
    if len(resp) >= 19 and resp[5] == 0x02:
        proto = int.from_bytes(resp[15:19], "little")
        flags: list[str] = []
        if proto == 0:
            flags.append("Standard RDP Security")
        if proto & 1:
            flags.append("TLS")
        if proto & 2:
            flags.append("CredSSP/NLA")
        if proto & 4:
            flags.append("RDSTLS")
        return "Microsoft Remote Desktop (RDP) [" + ", ".join(flags) + "]"
    if len(resp) >= 8 and resp[5] == 0x03:
        return "RDP Negotiation Failure (协议协商被拒绝)"
    return ""


def grab_banner_on_socket(sock: socket.socket, target: str, port: int) -> tuple[str, str]:
    """Return (banner, server_header_or_extra)."""
    http_ports = {80, 443, 8000, 8008, 8009, 8010, 8080, 8081, 8082, 8086, 8088, 8090, 8161, 8181, 8443, 8888, 9000, 9001, 9090, 9443}
    ssl_ports = {443, 8443, 9443, 465, 993, 995, 636, 990}
    active = sock
    try:
        if port in ssl_ports:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                active = ctx.wrap_socket(sock, server_hostname=None if ":" in target or target[0].isdigit() else target)
            except (OSError, ssl.SSLError):
                return "", ""
        if port in http_ports or port in ssl_ports:
            return _http_probe(active, target)
        if port == 3389:
            return _rdp_probe(active), ""
        sock.settimeout(0.7)
        try:
            data = sock.recv(512)
        except socket.timeout:
            return "", ""
        except OSError:
            return "", ""
        return _clean_banner(data), ""
    except OSError:
        return "", ""


def _scan_one_tcp(target: str, port: int, timeout: float, banners: bool) -> PortInfo | None:
    fam = socket.AF_INET6 if ":" in target else socket.AF_INET
    started = time.perf_counter()
    sock = socket.socket(fam, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        rc = sock.connect_ex((target, port))
        if rc != 0:
            return None
        latency = round((time.perf_counter() - started) * 1000, 2)
        banner, extra = grab_banner_on_socket(sock, target, port) if banners else ("", "")
        service = SERVICE_DB.service_name(port, "tcp")
        return PortInfo(
            port=port,
            protocol="tcp",
            state="open",
            service=service,
            extra_info=extra,
            banner=banner,
            reason="connect",
            latency_ms=latency,
            source="connect",
        )
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


scan_one_tcp = _scan_one_tcp


def scan_tcp_ports(
    target: str,
    ports: Iterable[int],
    concurrency: int = 200,
    timeout: float = 0.65,
    banners: bool = True,
    progress_cb=None,
    cancel_event=None,
    retry_pass: bool = True,
    on_open=None,
) -> PortScanResult:
    started = time.perf_counter()
    port_list = sorted(set(int(p) for p in ports if 1 <= int(p) <= 65535))
    total = len(port_list)
    result = PortScanResult(target=target)
    concurrency = max(1, min(int(concurrency), 1000))
    open_map: dict[int, PortInfo] = {}

    def emit_progress(pct: int | None = None, extra: str = "") -> None:
        if progress_cb:
            shown = int(result.tested / total * 100) if total else 100
            progress_cb(min(100, pct if pct is not None else shown), f"{target}：{extra or f'已测试 {result.tested}/{total} 端口'}，发现开放 {len(open_map)}")

    def _run_round(job_ports: list[int], workers: int, round_timeout: float, window: int, pass_label: str, base_pct: int, span_pct: int) -> None:
        if not job_ports:
            return
        iterator = iter(job_ports)
        pending: dict[futures.Future, int] = {}
        exhausted = False
        round_done = 0
        with futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ns-port") as pool:
            while pending or not exhausted:
                if cancel_event is not None and cancel_event.is_set():
                    result.cancelled = True
                    for f in pending:
                        f.cancel()
                    break
                while not exhausted and len(pending) < window:
                    try:
                        port = next(iterator)
                        pending[pool.submit(_scan_one_tcp, target, port, round_timeout, banners)] = port
                    except StopIteration:
                        exhausted = True
                if not pending:
                    break
                done, _ = futures.wait(set(pending.keys()), timeout=0.25, return_when=futures.FIRST_COMPLETED)
                for fut in done:
                    port = pending.pop(fut, 0)
                    round_done += 1
                    try:
                        p = fut.result()
                        if p is not None and p.port not in open_map:
                            open_map[p.port] = p
                            if on_open:
                                try:
                                    on_open(p)
                                except Exception:
                                    pass
                    except Exception:
                        pass
                if done and (len(done) >= 8 or round_done == len(job_ports)):
                    pct = base_pct + int(min(1.0, round_done / max(1, len(job_ports))) * span_pct)
                    emit_progress(pct, pass_label + f" {round_done}/{len(job_ports)}")
        result.tested += round_done

    # 第一轮：按用户设定并发严格限制在途连接数，避免超额排队导致突发丢包
    _run_round(port_list, concurrency, timeout, concurrency, "第一轮扫描", 0, 80)
    # 第二轮：对未确认开放的端口用半并发与更长超时复核，降低 NAT/代理/防火墙瞬断漏报
    if retry_pass and not result.cancelled:
        non_open = [p for p in port_list if p not in open_map]
        if non_open and len(non_open) <= 20000:
            retry_workers = max(16, min(96, concurrency // 2))
            _run_round(non_open, retry_workers, max(timeout, 0.85), retry_workers, "二次复核", 80, 20)

    result.open_ports = sorted(open_map.values(), key=lambda x: x.port)
    result.elapsed = time.perf_counter() - started
    if progress_cb:
        emit_progress(100, "完成" if not result.cancelled else "已取消（保留已确认结果）")
    return result
