from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import socket
import threading
import time
from collections import Counter
from typing import Any

import psutil

from .models import ConnectionInfo, InterfaceInfo
from .utils import normalize_mac, parse_arp_output, run_capture

VIRTUAL_KEYWORDS = (
    "vmware",
    "vethernet",
    "hyper-v",
    "virtualbox",
    "virtual adapter",
    "virtual ethernet",
    "tailscale",
    "zerotier",
    "wireguard",
    "tap-windows",
    "wsl",
    "bluetooth",
    "蓝牙",
    "npcap loopback",
    "loopback",
    "pseudo-interface",
    "kernel debug",
)


def _ip_from_addr(addr: Any) -> tuple[str, int]:
    if not addr:
        return "", 0
    if isinstance(addr, tuple):
        return str(addr[0]), int(addr[1])
    return str(getattr(addr, "ip", "")), int(getattr(addr, "port", 0))


def parse_routes_ipv4(text: str) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        if not all(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", p) for p in parts[:4]):
            continue
        if not parts[4].isdigit():
            continue
        try:
            ipaddress.IPv4Address(parts[0])
            ipaddress.IPv4Address(parts[1])
            ipaddress.IPv4Address(parts[2])
            ipaddress.IPv4Address(parts[3])
        except ValueError:
            continue
        routes.append(
            {
                "dest": parts[0],
                "mask": parts[1],
                "gateway": parts[2],
                "interface_ip": parts[3],
                "metric": int(parts[4]),
            }
        )
    return routes


def _norm_key(raw_key: str) -> str:
    return re.sub(r"[\s.]+", "", raw_key).lower()


def parse_ipconfig_all(text: str) -> list[dict[str, Any]]:
    """Parse both English and Chinese Windows `ipconfig /all` output."""
    sections: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    last_key = ""

    key_map = {
        "description": "description",
        "描述": "description",
        "physicaladdress": "mac",
        "物理地址": "mac",
        "ipv4address": "ipv4",
        "ipv4地址": "ipv4",
        "subnetmask": "netmask",
        "子网掩码": "netmask",
        "defaultgateway": "gateway",
        "默认网关": "gateway",
        "dnsservers": "dns",
        "dns服务器": "dns",
        "dhcpenabled": "dhcp_enabled",
        "dhcp已启用": "dhcp_enabled",
        "dhcpserver": "dhcp_server",
        "dhcp服务器": "dhcp_server",
    }

    def new_section(alias: str, header: str) -> dict[str, Any]:
        item: dict[str, Any] = {
            "alias": alias.strip(),
            "header": header.strip(),
            "ipv4": [],
            "dns": [],
            "gateways": [],
            "description": "",
            "mac": "",
            "netmask": "",
            "dhcp": "",
            "dhcp_server": "",
        }
        sections.append(item)
        return item

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            last_key = ""
            continue

        # 网卡节标题通常没有前导缩进，如 "无线局域网适配器 WLAN:" / "Ethernet adapter Ethernet0:"
        is_header = not line.startswith((" ", "\t")) and ":" in line and not stripped.lower().startswith("windows ip")
        if is_header:
            left = line.split(":", 1)[0].strip()
            m = re.search(r"(?:适配器|adapter)\s+(.+)$", left, re.I)
            alias = m.group(1).strip() if m else left
            current = new_section(alias, left)
            last_key = ""
            continue

        if current is None:
            continue

        key_match = re.match(r"^\s+([^:：]+?)\s*:\s*(.*)$", line)
        if key_match and ("." in key_match.group(1) or re.search(r"[A-Za-z\u4e00-\u9fff]", key_match.group(1))):
            raw_key, value = key_match.groups()
            nk = _norm_key(raw_key)
            field_name = next((v for k, v in key_map.items() if nk == k or nk.startswith(k)), None)
            # IPv6 行包含 "IPv6 地址"，而 key_map 没有它，会被忽略
            if field_name is None:
                last_key = ""
                continue
            value = value.strip()
            # 去掉 Windows 的 "(首选)" / "(Preferred)" 后缀
            value_clean = re.sub(r"\s*\((?:首选|Preferred)\)\s*$", "", value, flags=re.I).strip()
            last_key = field_name
            if field_name in ("ipv4",):
                ipm = re.search(r"\d{1,3}(?:\.\d{1,3}){3}", value_clean)
                if ipm:
                    current["ipv4"].append(ipm.group(0))
            elif field_name in ("dns", "gateway"):
                for ipm in _extract_ip_tokens(value_clean):
                    if ipm not in current["dns" if field_name == "dns" else "gateways"]:
                        current["dns" if field_name == "dns" else "gateways"].append(ipm)
            elif field_name == "mac":
                current["mac"] = normalize_mac(value_clean)
            elif field_name == "dhcp_enabled":
                current["dhcp"] = "已启用" if value_clean in ("是", "Yes") else "未启用"
            else:
                current[field_name] = value_clean
        else:
            # DNS / 默认网关的多行续行
            if last_key in ("dns", "gateway"):
                for ipm in _extract_ip_tokens(stripped):
                    bucket = current["dns"] if last_key == "dns" else current["gateways"]
                    if ipm not in bucket:
                        bucket.append(ipm)
    return sections


def _extract_ip_tokens(value: str) -> list[str]:
    found: list[str] = []
    for m in re.finditer(r"\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:]*(?:%[0-9A-Za-z]+)?", value):
        tok = m.group(0).rstrip(":")
        if not tok:
            continue
        clean = tok.split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(clean)
            if not addr.is_unspecified:
                found.append(clean)
        except ValueError:
            continue
    return found


class SystemInventory:
    """系统网络信息采集器（带“陈旧缓存 + 后台异步刷新”机制）。

    性能约束（v1.2.1 新增）：`route print -4` 与 `ipconfig /all` 是外部子进程调用，在杀毒软件扫描或系统繁忙时
    可能耗时数秒。UI 线程绝不能直接触发它们，因此：
    - 路由/ipconfig 均有内存缓存（TTL 20s），过期后由后台刷新线程更新；
    - UI 线程调用时传 `allow_wait=False`：有缓存立即返回旧缓存，无缓存立即返回空列表并让后台继续刷新，**零等待**；
    - 仅后台/后台 worker 线程（`allow_wait=True`，默认）首次无缓存时最多等待 0.8s；
    - 后台刷新完成后通过 `add_refresh_listener` 注册的回调通知上层（AppContext 借此发 Qt 信号刷新界面默认目标）。
    """

    _FIRST_WAIT_SEC = 0.8
    _BACKEND_QUEUE: concurrent.futures.ThreadPoolExecutor | None = None
    _BACKEND_LOCK = threading.Lock()

    @classmethod
    def _bg_pool(cls) -> concurrent.futures.ThreadPoolExecutor:
        with cls._BACKEND_LOCK:
            if cls._BACKEND_QUEUE is None:
                cls._BACKEND_QUEUE = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="ns-inventory-refresh")
            return cls._BACKEND_QUEUE

    def __init__(self) -> None:
        self._proc_cache: dict[int, tuple[str, str, float]] = {}
        self._prev_io: dict[str, tuple[int, int, float]] = {}
        self._routes_cache: tuple[float, list[dict[str, Any]]] = (0.0, [])
        self._ipconfig_cache: tuple[float, list[dict[str, Any]]] = (0.0, [])
        self._routes_lock = threading.Lock()
        self._ipconfig_lock = threading.Lock()
        self._routes_inflight = False
        self._ipconfig_inflight = False
        self._listeners: list[Any] = []
        self._listeners_lock = threading.Lock()

    def add_refresh_listener(self, callback) -> None:
        """注册“路由/ipconfig 后台刷新完成”回调（回调在后台线程执行，调用方自行转成 Qt 信号回主线程）。"""

        with self._listeners_lock:
            if callback not in self._listeners:
                self._listeners.append(callback)

    def _notify_refresh(self) -> None:
        with self._listeners_lock:
            cbs = list(self._listeners)
        for cb in cbs:
            try:
                cb()
            except Exception:
                pass

    def warm_up_async(self) -> None:
        """立即触发路由/ipconfig 的后台预热（不阻塞调用线程）。"""

        self._routes(allow_wait=False)
        self._ipconfig(allow_wait=False)

    def has_net_context(self) -> bool:
        """本机路由/ipconfig 缓存是否已经就绪（UI 可据此显示“后台识别中”而不是空白/错误回退）。"""

        with self._routes_lock:
            has_routes = bool(self._routes_cache[1])
        with self._ipconfig_lock:
            has_ipcfg = bool(self._ipconfig_cache[1])
        return has_routes or has_ipcfg

    def _routes(self, force: bool = False, allow_wait: bool = True, deadline: float | None = None) -> list[dict[str, Any]]:
        """读取 IPv4 路由表。优先返回缓存；过期或缺失时提交后台刷新；allow_wait=False 时绝不等待。"""

        with self._routes_lock:
            ts, cached = self._routes_cache
            fresh = (not force) and (time.time() - ts < 20.0) and bool(cached)
            if fresh:
                return cached
            need_spawn = not self._routes_inflight or force
            if need_spawn:
                self._routes_inflight = True
                self._bg_pool().submit(self._refresh_routes_worker)
            if cached:
                return cached  # 返回陈旧缓存，后台静默刷新（SWR）
            if not allow_wait:
                return []
        # 首次启动尚无任何缓存（仅后台线程/allow_wait=True 路径）：有限等待后台刷新（支持外部传入共享 deadline）
        if deadline is None:
            deadline = time.monotonic() + self._FIRST_WAIT_SEC
        while time.monotonic() < deadline:
            time.sleep(0.02)
            with self._routes_lock:
                ts2, cached2 = self._routes_cache
                if ts2 > ts and cached2:
                    return cached2
                if not self._routes_inflight:
                    break
        with self._routes_lock:
            return cached

    def _refresh_routes_worker(self) -> None:
        changed = False
        try:
            _, out, _ = run_capture(["route", "print", "-4"], timeout=5)
            routes = parse_routes_ipv4(out)
            if routes:
                with self._routes_lock:
                    self._routes_cache = (time.time(), routes)
                changed = True
        except Exception:
            pass
        finally:
            with self._routes_lock:
                self._routes_inflight = False
            if changed:
                self._notify_refresh()

    def _ipconfig(self, force: bool = False, allow_wait: bool = True, deadline: float | None = None) -> list[dict[str, Any]]:
        """读取 `ipconfig /all` 解析结果；策略同 `_routes`（缓存 + 后台刷新 + allow_wait=False 零等待）。"""

        with self._ipconfig_lock:
            ts, cached = self._ipconfig_cache
            fresh = (not force) and (time.time() - ts < 20.0) and bool(cached)
            if fresh:
                return cached
            need_spawn = not self._ipconfig_inflight or force
            if need_spawn:
                self._ipconfig_inflight = True
                self._bg_pool().submit(self._refresh_ipconfig_worker)
            if cached:
                return cached
            if not allow_wait:
                return []
        if deadline is None:
            deadline = time.monotonic() + self._FIRST_WAIT_SEC
        while time.monotonic() < deadline:
            time.sleep(0.02)
            with self._ipconfig_lock:
                ts2, cached2 = self._ipconfig_cache
                if ts2 > ts and cached2:
                    return cached2
                if not self._ipconfig_inflight:
                    break
        with self._ipconfig_lock:
            return cached

    def _refresh_ipconfig_worker(self) -> None:
        changed = False
        try:
            _, out, _ = run_capture(["ipconfig", "/all"], timeout=6)
            sections = parse_ipconfig_all(out)
            if sections:
                with self._ipconfig_lock:
                    self._ipconfig_cache = (time.time(), sections)
                changed = True
        except Exception:
            pass
        finally:
            with self._ipconfig_lock:
                self._ipconfig_inflight = False
            if changed:
                self._notify_refresh()

    def get_interfaces(self, force_config: bool = False, allow_wait: bool = True) -> list[InterfaceInfo]:
        """采集网卡列表；UI 线程务必传 allow_wait=False（只读已有缓存，缺失时立即返回并触发后台预热）。"""

        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        io_now = psutil.net_io_counters(pernic=True)
        now = time.monotonic()
        # routes 与 ipconfig 共用同一个总等待截止时间，避免各自等 0.8s 叠加成 1.6s+
        shared_deadline = (time.monotonic() + self._FIRST_WAIT_SEC) if allow_wait else None
        routes = self._routes(allow_wait=allow_wait, deadline=shared_deadline)
        ipcfg_sections = self._ipconfig(force=force_config, allow_wait=allow_wait, deadline=shared_deadline)

        default_routes = sorted(
            [r for r in routes if r["dest"] == "0.0.0.0" and r["mask"] == "0.0.0.0"],
            key=lambda r: r["metric"],
        )

        result: list[InterfaceInfo] = []
        for name, addr_list in addrs.items():
            st = stats.get(name)
            io = io_now.get(name)
            info = InterfaceInfo(name=name, is_up=st.isup if st else True)
            if st:
                info.mtu = st.mtu
                info.speed_mbps = st.speed
            if io:
                info.bytes_sent = io.bytes_sent
                info.bytes_recv = io.bytes_recv
                info.packets_sent = io.packets_sent
                info.packets_recv = io.packets_recv
                prev = self._prev_io.get(name)
                if prev:
                    dt = max(0.05, now - prev[2])
                    sent_delta = max(0, info.bytes_sent - prev[0])
                    recv_delta = max(0, info.bytes_recv - prev[1])
                    info.up_rate = sent_delta / dt
                    info.down_rate = recv_delta / dt
                self._prev_io[name] = (info.bytes_sent, info.bytes_recv, now)

            for a in addr_list:
                fam = a.family
                if fam == psutil.AF_LINK or getattr(fam, "value", None) in (-1, 18):
                    mac = normalize_mac(a.address)
                    if mac:
                        info.mac = mac
                elif fam == 2:  # AF_INET
                    ip = a.address.split("%", 1)[0]
                    if ip not in info.ipv4:
                        info.ipv4.append(ip)
                    if a.netmask and a.netmask not in info.netmasks:
                        info.netmasks.append(a.netmask)
                elif fam in (23, 10):  # AF_INET6
                    ip = a.address.split("%", 1)[0]
                    if ip not in info.ipv6:
                        info.ipv6.append(ip)

            # 通过本接口 IP 匹配默认网关
            iface_gw = ""
            for r in default_routes:
                if r["interface_ip"] in info.ipv4:
                    iface_gw = r["gateway"]
                    break
            info.gateway = iface_gw

            # 匹配 ipconfig 节，补 DNS/DHCP/描述
            low_name = name.lower()
            for sec in ipcfg_sections:
                alias = sec["alias"].lower()
                if alias == low_name or alias in low_name or low_name in alias or (sec["description"] and sec["description"].lower() in low_name):
                    if sec["ipv4"] and set(sec["ipv4"]) & set(info.ipv4):
                        info.dns = sec["dns"]
                        info.dhcp = sec["dhcp"]
                        info.description = sec["description"]
                        if not info.gateway and sec["gateways"]:
                            info.gateway = sec["gateways"][0]
                        if not info.mac:
                            info.mac = sec["mac"]
                        break

            haystack = f"{name} {info.description}".lower()
            info.is_virtual = any(kw in haystack for kw in VIRTUAL_KEYWORDS)
            result.append(info)

        # 默认有网关的真实物理接口排最前
        default_iface_ips = {r["interface_ip"] for r in default_routes}

        def sort_key(item: InterfaceInfo) -> tuple:
            is_def = bool(set(item.ipv4) & default_iface_ips)
            usable_ip = any(ipaddress.ip_address(ip).is_private and not ip.startswith("169.254.") for ip in item.ipv4)
            return (not is_def, item.is_virtual, not item.is_up, not usable_ip, item.name.lower())

        result.sort(key=sort_key)
        return result

    def local_subnets(self, include_virtual: bool = True, allow_wait: bool = True) -> list[dict[str, Any]]:
        interfaces = self.get_interfaces(allow_wait=allow_wait)
        subnets: list[dict[str, Any]] = []
        seen: set[str] = set()
        for iface in interfaces:
            if not iface.is_up or (iface.is_virtual and not include_virtual):
                continue
            for idx, ip in enumerate(iface.ipv4):
                if ip.startswith(("127.", "169.254.")):
                    continue
                mask = iface.netmasks[min(idx, len(iface.netmasks) - 1)] if iface.netmasks else "255.255.255.0"
                try:
                    prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
                    net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
                except ValueError:
                    continue
                if prefix < 16 or prefix > 30:
                    continue
                cidr = str(net)
                if cidr in seen:
                    continue
                seen.add(cidr)
                try:
                    gw_in_net = bool(iface.gateway and ipaddress.IPv4Address(iface.gateway) in net)
                except ValueError:
                    gw_in_net = False
                is_default = gw_in_net
                subnets.append(
                    {
                        "cidr": cidr,
                        "network": cidr,
                        "interface": iface.name,
                        "interface_ip": ip,
                        "netmask": mask,
                        "gateway": iface.gateway if gw_in_net else "",
                        "is_virtual": iface.is_virtual,
                        "default": is_default and not iface.is_virtual,
                        "host_count": max(1, net.num_addresses - 2),
                        "description": iface.description,
                    }
                )
        subnets.sort(key=lambda s: (not s["default"], s["is_virtual"], s["cidr"]))
        return subnets

    def primary_interface(self, interfaces: list[InterfaceInfo] | None = None) -> InterfaceInfo | None:
        if interfaces is None:
            interfaces = self.get_interfaces()
        with_gw = [i for i in interfaces if i.gateway and i.ipv4]
        if with_gw:
            return with_gw[0]
        usable = [i for i in interfaces if any(not ip.startswith(("127.", "169.254.")) for ip in i.ipv4)]
        return usable[0] if usable else (interfaces[0] if interfaces else None)

    def arp_cache(self) -> dict[str, str]:
        _, out, _ = run_capture(["arp", "-a"], timeout=5)
        return parse_arp_output(out)

    def _process_info(self, pid: int) -> tuple[str, str]:
        now = time.monotonic()
        cached = self._proc_cache.get(pid)
        if cached and now - cached[2] < 8:
            return cached[0], cached[1]
        name, path = "", ""
        try:
            p = psutil.Process(pid)
            name = p.name()
            try:
                path = p.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                path = ""
        except psutil.NoSuchProcess:
            name = "(已退出)"
        except (psutil.AccessDenied, PermissionError):
            name = f"PID {pid}"
        except Exception:
            name = f"PID {pid}"
        self._proc_cache[pid] = (name, path, now)
        return name, path

    def get_connections(self, kind: str = "all") -> list[ConnectionInfo]:
        conns: list[ConnectionInfo] = []
        try:
            raw_conns = psutil.net_connections(kind=kind)
        except psutil.AccessDenied:
            raw_conns = []
        for c in raw_conns:
            try:
                lip, lport = _ip_from_addr(c.laddr)
                rip, rport = _ip_from_addr(c.raddr)
                family = "IPv6" if c.family == socket.AF_INET6 else "IPv4"
                proto = "TCP" if c.type == 1 else "UDP" if c.type == 2 else str(c.type)
                raw_status = c.status or ""
                # UDP 无连接状态（psutil 返回 NONE）显示 “—”，避免与左侧“协议”列重复显示成两列 UDP
                status = "—" if proto == "UDP" and raw_status in ("", "NONE") else (raw_status or "—")
                pid = c.pid if c.pid and c.pid > 0 else None
                pname, ppath = self._process_info(pid) if pid else ("", "")
                conns.append(
                    ConnectionInfo(
                        protocol=proto,
                        family=family,
                        local_ip=lip,
                        local_port=lport,
                        remote_ip=rip,
                        remote_port=rport,
                        status=status,
                        pid=pid,
                        process_name=pname,
                        process_path=ppath,
                    )
                )
            except Exception:
                continue
        return conns

    @staticmethod
    def connection_summary(conns: list[ConnectionInfo]) -> dict[str, Any]:
        states = Counter(c.status for c in conns if c.status)
        tcp = sum(1 for c in conns if c.protocol == "TCP")
        udp = sum(1 for c in conns if c.protocol == "UDP")
        listen = sum(1 for c in conns if c.status == "LISTEN")
        established = sum(1 for c in conns if c.status == "ESTABLISHED")
        time_wait = sum(1 for c in conns if c.status == "TIME_WAIT")
        close_wait = sum(1 for c in conns if c.status == "CLOSE_WAIT")
        proc_counts: dict[tuple[str, int | None], list[int]] = {}
        for c in conns:
            key = (c.process_name or "(无归属/系统内核)", c.pid)
            arr = proc_counts.setdefault(key, [0, 0, 0])
            arr[0] += 1
            if c.status == "LISTEN":
                arr[1] += 1
            elif c.status == "ESTABLISHED":
                arr[2] += 1
        top_proc = [
            {"name": k[0], "pid": k[1] or 0, "total": v[0], "listen": v[1], "established": v[2]}
            for k, v in proc_counts.items()
        ]
        top_proc.sort(key=lambda x: x["total"], reverse=True)
        return {
            "total": len(conns),
            "tcp": tcp,
            "udp": udp,
            "listen": listen,
            "established": established,
            "time_wait": time_wait,
            "close_wait": close_wait,
            "states": dict(states.most_common()),
            "top_processes": top_proc[:12],
        }
