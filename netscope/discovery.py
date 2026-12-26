from __future__ import annotations

import concurrent.futures as futures
import copy
import ipaddress
import logging
import socket
import threading
import time
from dataclasses import dataclass, field

import psutil

from .models import HostInfo, PortInfo
from .osdetect import guess_os
from .oui import OUIDatabase
from .ports import SERVICE_DB, scan_one_tcp
from .probes import mdns_discover, netbios_status, ping_host, ssdp_discover, tcp_ping
from .utils import normalize_mac, parse_arp_output, run_capture


@dataclass
class DiscoveryOptions:
    mode: str = "fast"  # fast | nmap | deep
    timeout_ms: int = 700
    concurrency: int = 64
    scapy_arp: bool = False  # Nmap ARP 在 Npcap 下更稳；Scapy 作为可选补测
    use_nmap_discover: bool = True
    netbios: bool = True
    dns: bool = True
    ssdp: bool = True
    mdns: bool = True
    port_mode: str = "top32"  # none | top32 | top100
    nmap_path: str = ""
    local_ip: str = ""  # 绑定出口网卡 IP，保证组播与 ARP 走对网卡


@dataclass
class DiscoveryResult:
    hosts: list[HostInfo] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    elapsed: float = 0.0
    cancelled: bool = False
    scanned_targets: int = 0


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _resolve_inputs(targets: list[str]) -> tuple[list[str], dict[str, str]]:
    """Resolve literal hostnames to IPs so multicast hints and port tables match cleanly."""
    literal_ips: list[str] = []
    names: list[str] = []
    for t in targets:
        if _is_ip(t):
            literal_ips.append(t)
        else:
            names.append(t)
    resolved: dict[str, str] = {}
    if names:
        def _res(name: str) -> tuple[str, str]:
            try:
                infos = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
                return name, infos[0][4][0] if infos else ""
            except OSError:
                return name, ""

        with futures.ThreadPoolExecutor(max_workers=16) as pool:
            for name, ip in pool.map(_res, names):
                if ip:
                    resolved[name] = ip
    ordered: list[str] = []
    seen: set[str] = set()
    for item in literal_ips + list(resolved.values()):
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    hostname_map = {ip: name for name, ip in resolved.items()}
    return ordered, hostname_map


def _reverse_dns_timeout(ip: str, timeout_s: float = 0.9) -> str:
    box: list[str] = []

    def work() -> None:
        try:
            box.append(socket.gethostbyaddr(ip)[0])
        except OSError:
            pass

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout=timeout_s)
    return box[0] if box else ""


def _scapy_iface_for_ip(local_ip: str):
    try:
        from scapy.all import conf

        for iface in conf.ifaces.values():
            if getattr(iface, "ip", "") == local_ip:
                return iface
    except Exception:
        pass
    return None


def scapy_arp_sweep(targets: list[str], local_ip: str = "", timeout_s: float = 1.6, cancel_event: threading.Event | None = None) -> tuple[dict[str, tuple[str, float | None]], str]:
    """Active ARP request/reply using Scapy L2 sockets. Returns (ip -> (mac, rtt_ms), error)."""
    logging.getLogger("scapy").setLevel(logging.ERROR)
    result: dict[str, tuple[str, float | None]] = {}
    try:
        from scapy.all import ARP, Ether, conf, srp

        conf.verb = 0
    except Exception as exc:
        return result, f"Scapy 初始化失败：{exc}"

    iface = _scapy_iface_for_ip(local_ip) if local_ip else None
    batch_size = 128
    for start in range(0, len(targets), batch_size):
        if cancel_event is not None and cancel_event.is_set():
            break
        batch = targets[start : start + batch_size]
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=batch)
        kwargs = {"timeout": timeout_s, "retry": 1, "verbose": 0}
        if iface is not None:
            kwargs["iface"] = iface
        try:
            ans, _ = srp(pkt, **kwargs)
        except PermissionError as exc:
            return result, f"权限不足（Npcap 原始包发送需管理员）：{exc}"
        except OSError as exc:
            return result, f"Npcap/网卡原始包发送失败：{exc}"
        except Exception as exc:
            return result, f"Scapy ARP 探测异常：{type(exc).__name__}: {exc}"
        for snd, rcv in ans:
            ip = getattr(rcv, "psrc", "") or ""
            mac = getattr(rcv, "hwsrc", "") or ""
            if ip and mac:
                rtt = None
                try:
                    rtt = round(max(0.0, float(rcv.time) - float(snd.sent_time)) * 1000, 2)
                except Exception:
                    rtt = None
                result[ip] = (mac.upper(), rtt)
    return result, ""


def _local_ip_macs() -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        for addrs in psutil.net_if_addrs().values():
            mac = ""
            ips: list[str] = []
            for a in addrs:
                if a.family == psutil.AF_LINK:
                    mac = normalize_mac(a.address)
                elif a.family == 2:
                    ips.append(a.address.split("%", 1)[0])
            if mac:
                for ip in ips:
                    result[ip] = mac
    except Exception:
        pass
    return result


def _local_listen_tcp_ports() -> list[int]:
    ports: set[int] = set()
    try:
        for c in psutil.net_connections(kind="tcp"):
            if c.status == "LISTEN" and c.laddr:
                p = c.laddr[1]
                if 1 <= int(p) <= 65535:
                    ports.add(int(p))
    except Exception:
        pass
    return sorted(ports)


def _extract_xml(text: str) -> str:
    start = text.find("<?xml")
    if start < 0:
        start = text.find("<nmaprun")
    end = text.rfind("</nmaprun>")
    if start >= 0 and end > start:
        return text[start : end + len("</nmaprun>")]
    return text


def nmap_discovery_batch(nmap_path: str, targets: list[str], cancel_event: threading.Event | None = None, include_down: bool = False) -> tuple[list[HostInfo], str]:
    from .nmap_parse import parse_nmap_xml

    collected: list[HostInfo] = []
    notes: list[str] = []
    batch_size = 128
    for start in range(0, len(targets), batch_size):
        if cancel_event is not None and cancel_event.is_set():
            break
        batch = targets[start : start + batch_size]
        args = [
            nmap_path, "-sn", "-n", "-T4", "-PR", "-PE", "-PS22,80,443,445,3389",
            "--host-timeout", "4s", "--min-rate", "300", "-v", "-oX", "-",
            *batch,
        ]
        code, out, err = run_capture(args, timeout=max(40, min(120, len(batch) // 2 + 25)))
        xml_text = _extract_xml(out)
        if xml_text.strip():
            try:
                rep = parse_nmap_xml(xml_text, include_down=include_down)
                collected.extend(rep.hosts)
                continue
            except Exception as exc:
                notes.append(f"Nmap XML 解析异常：{exc}")
        if code != 0:
            msg = (err or out or "").strip().splitlines()
            notes.append(f"Nmap -sn 退出码 {code}：{msg[-1][:140] if msg else '无输出'}")
    return collected, "；".join(notes[:3])


def _probe_ip_ping_tcp(ip: str, timeout_ms: int, allow_tcp_fallback: bool = True) -> tuple[str, bool, float | None, int | None, str, list[int]]:
    p = ping_host(ip, timeout_ms=timeout_ms, count=1)
    if p.alive:
        return ip, True, p.rtt_ms, p.ttl, "ICMP", []
    if allow_tcp_fallback and ":" not in ip:
        alive, rtt, hints = tcp_ping(ip, ports=(445, 3389, 80, 443, 22, 139), timeout=min(0.32, max(0.18, timeout_ms / 2200)))
        if alive:
            return ip, True, rtt, None, "TCP Ping", hints
    return ip, False, None, None, "", []


def discover_network(
    targets: list[str],
    options: DiscoveryOptions,
    oui: OUIDatabase | None = None,
    progress_cb=None,
    cancel_event: threading.Event | None = None,
    on_host=None,
) -> DiscoveryResult:
    """Multi-source LAN/host discovery. All mutable state is mutated on the caller thread."""
    started = time.perf_counter()
    cancel_event = cancel_event or threading.Event()
    result = DiscoveryResult(scanned_targets=len(targets))
    notes = result.notes
    oui = oui or OUIDatabase(options.nmap_path)

    def progress(pct: int, msg: str) -> None:
        if progress_cb:
            progress_cb(pct, msg)

    found: dict[str, HostInfo] = {}
    local_macs = _local_ip_macs()
    work_ips, hostname_map = _resolve_inputs(targets)
    result.scanned_targets = len(work_ips)
    target_set = set(work_ips)
    ipv4_work = [ip for ip in work_ips if ":" not in ip]
    if not work_ips:
        result.notes.append("目标解析后为空（域名可能无法解析）。")
        result.elapsed = time.perf_counter() - started
        return result

    def ensure(ip: str, source: str) -> tuple[HostInfo, bool]:
        is_new = ip not in found
        if is_new:
            h = HostInfo(ip=ip, status="up", sources=[source])
            if ip in hostname_map and not h.hostname:
                h.hostname = hostname_map[ip]
            found[ip] = h
        else:
            h = found[ip]
            h.status = "up"
            h.last_seen = time.time()
            if source and source not in h.sources:
                h.sources.append(source)
            if ip in hostname_map and not h.hostname:
                h.hostname = hostname_map[ip]
        if ip in local_macs:
            h.mac = local_macs[ip]
            if "本机" not in h.sources:
                h.sources.append("本机")
        return h, is_new

    def publish(h: HostInfo) -> None:
        if on_host:
            try:
                on_host(copy.deepcopy(h))
            except Exception:
                pass

    # 1. 预读 ARP 缓存（只用来补 MAC，不把缓存条目当成在线证据，避免陈旧条目误报）
    _, arp_out, _ = run_capture(["arp", "-a"], timeout=5)
    known_mac = parse_arp_output(arp_out)

    # 2. 并行后台执行 SSDP / mDNS 组播发现，与 ARP/Ping 重叠进行
    multicast_pool = futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="ns-mdns")
    ssdp_future = multicast_pool.submit(ssdp_discover, options.local_ip or "0.0.0.0", 2.0, cancel_event) if options.ssdp else None
    mdns_future = multicast_pool.submit(mdns_discover, 2.0, cancel_event) if options.mdns else None

    # 3. Nmap -sn（含 ARP）在独立线程并发执行；主线程同时跑 Ping 采 TTL，避免串行等待
    nmap_pool = futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="ns-nmap-discover")
    nmap_future = None
    if options.use_nmap_discover and options.nmap_path and not cancel_event.is_set():
        progress(4, f"正在并发启动 Nmap -sn（ARP/ICMP/TCP Ping）与系统 Ping（{len(work_ips)} 个目标）…")
        nmap_future = nmap_pool.submit(nmap_discovery_batch, options.nmap_path, work_ips, cancel_event, False)

    # 可选的 Scapy ARP 补测（若用户显式勾选）
    if options.scapy_arp and ipv4_work and not cancel_event.is_set():
        arp_map, arp_err = scapy_arp_sweep(ipv4_work, options.local_ip, timeout_s=1.6, cancel_event=cancel_event)
        if arp_err:
            notes.append("Scapy 补测：" + arp_err)
        for ip, (mac, rtt) in arp_map.items():
            h, _ = ensure(ip, "Scapy ARP")
            h.mac = mac
            if rtt is not None and (h.latency_ms is None or rtt < h.latency_ms):
                h.latency_ms = rtt
            publish(h)

    # 4. ICMP Ping + TCP Ping（补漏并采集 TTL 用于 OS 指纹；即时发布每个存活结果）
    if not cancel_event.is_set():
        progress(35, f"正在并发执行 Ping / TCP Ping 探测（并发 {options.concurrency}）…")
        done_count = 0
        workers = max(4, min(int(options.concurrency), 96))
        with futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ns-ping") as pool:
            futs = {pool.submit(_probe_ip_ping_tcp, ip, options.timeout_ms, True): ip for ip in work_ips}
            for fut in futures.as_completed(futs):
                if cancel_event.is_set():
                    for f in futs:
                        f.cancel()
                    break
                done_count += 1
                try:
                    ip, alive, rtt, ttl, source, hints = fut.result()
                except Exception:
                    continue
                if alive:
                    existed = ip in found
                    h, is_new = ensure(ip, source or "Ping")
                    if rtt is not None and (h.latency_ms is None or rtt < h.latency_ms):
                        h.latency_ms = rtt
                    if ttl is not None:
                        h.ttl = ttl
                    for port in hints:
                        h.upsert_port(PortInfo(port=port, protocol="tcp", state="open", service=SERVICE_DB.service_name(port, "tcp"), reason="tcp-ping"))
                    if is_new or existed:
                        publish(h)
                if done_count % 16 == 0 or done_count == len(work_ips):
                    pct = 35 + int(done_count / max(1, len(work_ips)) * 30)
                    progress(min(65, pct), f"Ping/TCP Ping 进度 {done_count}/{len(work_ips)}，累计在线 {len(found)} 台。")

    # 收集并发 Nmap -sn 结果（通常此时已完成，不额外等待）
    if nmap_future is not None:
        try:
            nmap_hosts, nmap_err = nmap_future.result(timeout=75)
        except Exception as exc:
            nmap_hosts, nmap_err = [], f"Nmap 发现线程异常：{exc}"
        for nh in nmap_hosts:
            h, _ = ensure(nh.ip, "Nmap -sn")
            # 保留已有 TTL 与 Ping 端口信息，融合 Nmap 的 MAC/厂商/存活依据/srtt
            h.merge(nh)
            publish(h)
        if nmap_err:
            notes.append("Nmap 存活扫描提示：" + nmap_err)
        progress(67, f"Nmap 存活结果已合并：Nmap 报告 {len(nmap_hosts)} 台，当前总在线 {len(found)} 台。")
    nmap_pool.shutdown(wait=False)

    # 5. 汇总组播发现（SSDP / mDNS 收到响应本身即证明主机在线）
    ssdp_data: dict[str, dict] = {}
    mdns_data: dict[str, dict] = {}
    try:
        if ssdp_future is not None:
            ssdp_data = ssdp_future.result(timeout=4)
    except Exception:
        ssdp_data = {}
    try:
        if mdns_future is not None:
            mdns_data = mdns_future.result(timeout=4)
    except Exception:
        mdns_data = {}
    multicast_pool.shutdown(wait=False)

    for ip, info in ssdp_data.items():
        if ip not in target_set:
            continue
        h, _ = ensure(ip, "SSDP")
        h.upnp_server = info.get("server", "") or h.upnp_server
        h.upnp_location = info.get("location", "") or h.upnp_location
        for st in info.get("st", []):
            if st not in h.upnp_st:
                h.upnp_st.append(st)
        publish(h)
    for ip, info in mdns_data.items():
        if ip not in target_set:
            continue
        h, _ = ensure(ip, "mDNS")
        for hn in info.get("hostnames", []):
            if hn and (not h.hostname or (len(h.hostname) < 4 and h.hostname.lower() in hn.lower())):
                h.hostname = hn
        if info.get("instances"):
            h.mdns_info = "实例: " + ", ".join(info["instances"][:5])
        if info.get("services"):
            h.mdns_info = (h.mdns_info + " | 服务: " + ", ".join(info["services"][:6])).strip(" |")
        if info.get("model"):
            h.mdns_info = (h.mdns_info + f" | 型号: {info['model']}").strip(" |")
        publish(h)

    # 补 ARP 缓存 MAC（仅在活跃探测已确认在线的主机上使用）
    for ip, h in found.items():
        if not h.mac and ip in known_mac:
            h.mac = known_mac[ip]
        if h.mac and not h.vendor:
            h.vendor = oui.label(h.mac)

    progress(70, f"存活主机合并完成：{len(found)} 台。正在采集 NetBIOS / 主机名…")

    # 6. NetBIOS 名称、MAC、Server Service 指纹
    if options.netbios and not cancel_event.is_set():
        targets_nb = [ip for ip in found if ":" not in ip][:1024]
        with futures.ThreadPoolExecutor(max_workers=32, thread_name_prefix="ns-nb") as pool:
            futs = {pool.submit(netbios_status, ip, 0.6): ip for ip in targets_nb}
            for fut in futures.as_completed(futs):
                if cancel_event.is_set():
                    break
                ip = futs[fut]
                try:
                    nb = fut.result()
                except Exception:
                    continue
                h = found.get(ip)
                if not h:
                    continue
                if nb.get("mac") and not h.mac:
                    h.mac = nb["mac"]
                    if not h.vendor:
                        h.vendor = oui.label(h.mac)
                for n in nb.get("names", []):
                    if n and n not in h.netbios_names and n.upper() not in ("__MSBROWSE__", "MSBROWSE"):
                        h.netbios_names.append(n)
                if nb.get("workgroup"):
                    h.workgroup = nb["workgroup"]
                if nb.get("server_service"):
                    h.netbios_server = True
                if not h.hostname and h.netbios_names:
                    preferred = next((n for n in h.netbios_names if n != h.workgroup), h.netbios_names[0])
                    h.hostname = preferred
        progress(78, "NetBIOS 指纹采集完成。")

    # 7. 反向 DNS 主机名
    if options.dns and not cancel_event.is_set():
        need_dns = [ip for ip, h in found.items() if not h.hostname][:512]
        if need_dns:
            with futures.ThreadPoolExecutor(max_workers=24, thread_name_prefix="ns-dns") as pool:
                futs = {pool.submit(_reverse_dns_timeout, ip, 0.8): ip for ip in need_dns}
                for fut in futures.as_completed(futs):
                    ip = futs[fut]
                    try:
                        hn = fut.result()
                    except Exception:
                        hn = ""
                    if hn and ip in found and not found[ip].hostname:
                        found[ip].hostname = hn
            progress(83, "反向 DNS 查询完成。")

    # 8. 常见端口轻量探测（为 OS 推断和端口表补充真实证据；含二次复核降低丢包漏报）
    if options.port_mode != "none" and not cancel_event.is_set():
        port_count = 32 if options.port_mode == "top32" else 100
        top_ports = list(dict.fromkeys(SERVICE_DB.top_ports(port_count, "tcp")))[:port_count]
        hosts_for_ports = list(found.values())[: (1024 if port_count <= 32 else 256)]
        local_listeners = _local_listen_tcp_ports()
        per_host_jobs: dict[str, list[int]] = {}
        for h in hosts_for_ports:
            plist = list(top_ports)
            if h.ip in local_macs:
                for lp in local_listeners:
                    if lp not in plist:
                        plist.append(lp)
            per_host_jobs[h.ip] = plist
        acc_ports: dict[str, list[PortInfo]] = {ip: [] for ip in per_host_jobs}
        open_keys: set[tuple[str, int]] = set()

        def run_port_round(job_list: list[tuple[str, int]], workers: int, round_timeout: float, base_pct: int, span_pct: int, label: str) -> bool:
            if not job_list:
                return True
            done_jobs = 0
            pending_map: dict[futures.Future, tuple[str, int]] = {}
            iterator = iter(job_list)
            exhausted = False
            interrupted = False
            with futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ns-quickport") as pool:
                while pending_map or not exhausted:
                    if cancel_event.is_set():
                        interrupted = True
                        result.cancelled = True
                        for f in pending_map:
                            f.cancel()
                        break
                    while not exhausted and len(pending_map) < workers:
                        try:
                            ip, port = next(iterator)
                            pending_map[pool.submit(scan_one_tcp, ip, port, round_timeout, True)] = (ip, port)
                        except StopIteration:
                            exhausted = True
                    if not pending_map:
                        break
                    done, _ = futures.wait(set(pending_map.keys()), timeout=0.25, return_when=futures.FIRST_COMPLETED)
                    for fut in done:
                        ip, _ = pending_map.pop(fut)
                        done_jobs += 1
                        try:
                            pinfo = fut.result()
                            if pinfo is not None:
                                acc_ports[ip].append(pinfo)
                                open_keys.add((ip, pinfo.port))
                        except Exception:
                            pass
                    if done_jobs % 128 < max(1, len(done)) or done_jobs == len(job_list):
                        pct = base_pct + int(done_jobs / max(1, len(job_list)) * span_pct)
                        progress(min(96, pct), f"{label} {done_jobs}/{len(job_list)}，已确认开放端口 {len(open_keys)} 个。")
            # 每轮结束先把已确认的开放端口合并发布
            for ip, plist in acc_ports.items():
                if ip in found and plist:
                    for pi in plist:
                        found[ip].upsert_port(pi)
            for h in hosts_for_ports:
                publish(found[h.ip])
            return not interrupted

        total_round1 = sum(len(v) for v in per_host_jobs.values())
        progress(85, f"正在对 {len(hosts_for_ports)} 台在线主机探测常见端口（第一轮 {total_round1} 项）…")
        first_workers = min(160, max(48, options.concurrency * 2))
        completed = run_port_round(
            [(ip, p) for ip, plist in per_host_jobs.items() for p in plist],
            first_workers,
            0.55 if port_count <= 32 else 0.6,
            85,
            8,
            "第一轮端口探测",
        )
        if completed and not cancel_event.is_set():
            missing_jobs = [
                (ip, p)
                for ip, plist in per_host_jobs.items()
                for p in plist
                if (ip, p) not in open_keys
            ]
            if missing_jobs:
                run_port_round(
                    missing_jobs,
                    min(80, max(32, first_workers // 2)),
                    0.9,
                    93,
                    3,
                    "二次复核端口",
                )
        for ip, plist in acc_ports.items():
            if ip in found and plist:
                for pi in plist:
                    found[ip].upsert_port(pi)

    # 9. 操作系统启发式推断（保留 Nmap -O 的精确结果）
    progress(97, "正在汇总指纹证据并推断操作系统与厂商信息…")
    for h in found.values():
        if not h.mac and h.ip in local_macs:
            h.mac = local_macs[h.ip]
        if h.mac and not h.vendor:
            h.vendor = oui.label(h.mac)
        banners = {p.port: f"{p.banner} {p.version_text} {p.extra_info}" for p in h.open_ports()}
        port_hints = list(h.open_ports())
        extra_hint_ports: list[int] = []
        if "_ipp" in " ".join(h.mdns_info).lower() or "_ipp" in " ".join(h.os_evidence).lower():
            extra_hint_ports.append(631)
        if h.os_accuracy is None and not (h.os_name and "实测" in h.os_name):
            g = guess_os(
                ttl=h.ttl,
                ports=port_hints + extra_hint_ports,
                banners=banners,
                netbios_names=h.netbios_names,
                netbios_server_service=h.netbios_server,
                upnp_server=h.upnp_server,
                upnp_location=h.upnp_location,
                upnp_st=h.upnp_st,
            )
            h.os_name = g["os_name"]
            h.os_family = g["os_family"] or h.os_family
            h.os_confidence = g["confidence"]
            if g["device_type"] and (not h.device_type or h.device_type in ("未知", "未知设备")):
                h.device_type = g["device_type"]
            merged_ev = list(g["evidence"])
            if h.mdns_info:
                merged_ev.insert(0, f"mDNS/Bonjour：{h.mdns_info}")
            for ev in h.os_evidence:
                if ev and ev not in merged_ev:
                    merged_ev.append(ev)
            h.os_evidence = merged_ev[:20]
        elif h.os_accuracy is None and h.os_name:
            if h.mdns_info:
                h.os_evidence.append(f"mDNS/Bonjour：{h.mdns_info}")

    def sort_key(h: HostInfo):
        try:
            ip = ipaddress.ip_address(h.ip)
            return (ip.version, int(ip))
        except ValueError:
            return (99, h.ip)

    result.hosts = sorted(found.values(), key=sort_key)
    result.cancelled = result.cancelled or cancel_event.is_set()
    result.elapsed = time.perf_counter() - started
    progress(100, f"{'已取消，保留部分结果' if result.cancelled else '扫描完成'}：共发现 {len(result.hosts)} 台在线主机，耗时 {result.elapsed:.1f} 秒。")
    return result
