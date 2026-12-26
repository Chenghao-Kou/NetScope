from __future__ import annotations

import re
from typing import Iterable

from .models import PortInfo


def initial_ttl(ttl: int) -> int:
    if ttl <= 64:
        return 64
    if ttl <= 128:
        return 128
    return 255


def _port_ints(ports: Iterable[int | PortInfo]) -> set[int]:
    result: set[int] = set()
    for item in ports:
        if isinstance(item, PortInfo):
            if item.state.startswith("open"):
                result.add(item.port)
        else:
            result.add(int(item))
    return result


def guess_os(
    ttl: int | None = None,
    ports: Iterable[int | PortInfo] = (),
    banners: dict[int, str] | None = None,
    netbios_names: list[str] | None = None,
    netbios_server_service: bool = False,
    upnp_server: str = "",
    upnp_location: str = "",
    upnp_st: list[str] | None = None,
) -> dict:
    """Explainable passive/lightweight OS and device heuristic.

    Never claims exact Windows build numbers; exact identification belongs to Nmap -O / -sV.
    """
    scores: dict[str, int] = {"Windows": 0, "Linux": 0, "macOS": 0, "网络设备/嵌入式": 0, "打印机": 0}
    families = {"Windows": "Windows", "Linux": "Linux", "macOS": "Darwin/macOS", "网络设备/嵌入式": "Embedded", "打印机": "Embedded"}
    types = {"Windows": "工作站/服务器", "Linux": "Linux 主机", "macOS": "macOS 设备", "网络设备/嵌入式": "网络设备", "打印机": "打印机"}
    evidence: list[str] = []

    open_set = _port_ints(ports)
    netbios_names = netbios_names or []
    upnp_st = upnp_st or []
    banners = banners or {}

    def add(key: str, points: int, reason: str) -> None:
        scores[key] = scores.get(key, 0) + points
        if reason and reason not in evidence:
            evidence.append(reason)

    if ttl is not None:
        base = initial_ttl(ttl)
        hops = max(0, base - ttl)
        if base == 128:
            add("Windows", 42, f"TTL={ttl}（初始 TTL≈128，距目标约 {hops} 跳；Windows 常见特征）")
        elif base == 64:
            add("Linux", 20, f"TTL={ttl}（初始 TTL≈64，Linux/Unix 常见，但也可能是网络设备）")
            add("macOS", 12, f"TTL={ttl}（macOS/BSD 同样常以 64 为初始 TTL）")
            add("网络设备/嵌入式", 8, f"TTL={ttl}（嵌入式 Linux 网络设备也常用初始 TTL 64）")
        else:
            add("网络设备/嵌入式", 24, f"TTL={ttl}（初始 TTL≈255，常见于交换机、路由器等网络设备）")

    if 3389 in open_set:
        add("Windows", 40, "开放 TCP/3389（Microsoft 远程桌面 RDP 常用端口）")
    if 135 in open_set or 139 in open_set:
        add("Windows", 24, f"开放 {', '.join(str(p) for p in (135, 139) if p in open_set)}（RPC / NetBIOS 会话服务特征）")
    if 445 in open_set:
        add("Windows", 14, "开放 TCP/445（SMB 文件共享，Windows 常见；Linux Samba 亦可能开放）")
        add("Linux", 6, "开放 TCP/445（Samba 可能性）")
    if 22 in open_set:
        add("Linux", 16, "开放 TCP/22（SSH，Linux/Unix 常见）")
        add("网络设备/嵌入式", 6, "开放 TCP/22（网络设备管理 SSH）")
    if 23 in open_set:
        add("网络设备/嵌入式", 18, "开放 TCP/23（Telnet 管理服务，路由器/交换机常见）")
    if 53 in open_set:
        add("网络设备/嵌入式", 10, "开放 53/DNS 服务（家用路由与网关设备常见内置 DNS）")
        add("Linux", 4, "开放 53/DNS 服务（Linux 服务器亦常见）")
    if 161 in open_set:
        add("网络设备/嵌入式", 20, "开放/响应 UDP 或 TCP 161（SNMP 网络管理特征）")
    if 548 in open_set or 7000 in open_set:
        add("macOS", 26, f"开放 {', '.join(str(p) for p in (548, 7000) if p in open_set)}（AFP/AirPlay 苹果生态服务）")
    if open_set & {515, 631, 9100}:
        add("打印机", 65, f"开放打印服务端口 {sorted(open_set & {515, 631, 9100})}（IPP/LPD/RAW 9100）")
    if open_set & {8291, 8728, 8729}:
        add("网络设备/嵌入式", 55, "开放 MikroTik RouterOS Winbox/API 端口（8291/8728/8729）")
        evidence.append("指纹指向 MikroTik RouterOS")

    for port, banner in banners.items():
        b = banner or ""
        low = b.lower()
        if not b:
            continue
        if "openssh_for_windows" in low or "openssh for windows" in low:
            add("Windows", 80, f"TCP/{port} Banner 明确包含 OpenSSH_for_Windows：{b[:60]}")
        m = re.search(r"OpenSSH[_/ ]([\d.p]+)(?:\s+(\S+))?", b, re.I)
        if m:
            distro = m.group(2) or ""
            if "ubuntu" in distro.lower():
                add("Linux", 75, f"SSH Banner 指向 Ubuntu：{b[:70]}")
            elif "debian" in distro.lower():
                add("Linux", 70, f"SSH Banner 指向 Debian：{b[:70]}")
            elif "win" in distro.lower():
                add("Windows", 80, f"SSH Banner 指向 Windows：{b[:70]}")
            else:
                add("Linux", 26, f"SSH 服务 Banner：{b[:70]}")
        for vendor_kw, label in (
            ("openwrt", "OpenWrt 固件"),
            ("mikrotik", "MikroTik RouterOS"),
            ("routeros", "MikroTik RouterOS"),
            ("tp-link", "TP-Link 路由器"),
            ("huawei", "华为网络设备/路由"),
            ("xiaomi", "小米路由/智能设备"),
            ("tenda", "腾达路由器"),
            ("asus", "华硕路由器"),
            ("synology", "群晖 Synology NAS"),
            ("qnap", "威联通 QNAP NAS"),
            ("hikvision", "海康威视设备"),
            ("dahua", "大华设备"),
        ):
            if vendor_kw in low:
                add("网络设备/嵌入式", 45, f"服务 Banner 包含 {label} 标识：{b[:70]}")
        srv = re.search(r"Server:\s*([^\r\n]+)", b, re.I)
        if srv:
            val = srv.group(1).strip()[:60]
            add("网络设备/嵌入式", 5, f"HTTP Server 响应头：{val}（仅弱提示）")

    if netbios_names:
        add("Windows", 30 if ttl in (None, 128) or (ttl or 0) > 64 else 12, f"NetBIOS NBSTAT 有响应（名称：{', '.join(netbios_names[:3])}）")
        if netbios_server_service:
            add("Windows", 12, "NetBIOS 开放 Server Service (<20>，文件共享服务运行中)")

    upnp_text = f"{upnp_server} {' '.join(upnp_st)} {upnp_location}".lower()
    if upnp_text.strip():
        evidence.append(f"UPnP/SSDP 指纹：{(upnp_server or (upnp_st[0] if upnp_st else ''))[:100]}")
        if "microsoft-windows" in upnp_text or "windows" in upnp_text:
            add("Windows", 50, "UPnP SERVER 包含 Microsoft Windows 标识")
        if "openwrt" in upnp_text:
            add("网络设备/嵌入式", 65, "UPnP 标识包含 OpenWrt")
        if "linux" in upnp_text:
            add("Linux", 30, "UPnP SERVER 包含 Linux 标识")
        is_gateway_upnp = any(k in upnp_text for k in ("internetgatewaydevice", "wanipconnection", "wancommoninterfaceconfig", "lanhostconfigmanagement"))
        if "router" in upnp_text or is_gateway_upnp:
            add("网络设备/嵌入式", 65 if is_gateway_upnp else 35, "SSDP 设备类型为 InternetGatewayDevice / Router（明确的网关路由设备角色）")
        for kw, label in (("huawei", "华为"), ("tp-link", "TP-Link"), ("xiaomi", "小米"), ("synology", "群晖"), ("hikvision", "海康威视")):
            if kw in upnp_text:
                add("网络设备/嵌入式", 30, f"SSDP 标识包含厂商关键字：{label}")

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    top_name, top_score = ranked[0]
    second_score = ranked[1][1] if len(ranked) > 1 else 0

    # 特别识别明确的路由/NAS/打印设备标签
    device_type = types[top_name]
    specific_os = ""
    if scores["打印机"] >= 55 and scores["打印机"] >= top_score:
        top_name = "打印机"
        device_type = "网络打印机"
        specific_os = "打印机嵌入式系统（IPP/LPD 指纹）"
    elif scores["网络设备/嵌入式"] >= 40 and scores["网络设备/嵌入式"] >= top_score:
        device_type = "路由器/网络设备"
        if "mikrotik" in " ".join(evidence).lower() or "routeros" in " ".join(evidence).lower():
            specific_os = "MikroTik RouterOS（指纹推测）"
        elif "openwrt" in " ".join(evidence).lower():
            specific_os = "OpenWrt（UPnP/服务指纹推测）"
        elif "群晖" in " ".join(evidence):
            specific_os = "Synology DSM（服务/UPnP 标识推测）"
            device_type = "NAS 存储"
        else:
            specific_os = "嵌入式 Linux / 网络设备固件（推测）"

    if top_score <= 0:
        return {
            "os_name": "未知（指纹证据不足）",
            "os_family": "",
            "device_type": device_type if device_type != "未知" else "未知",
            "confidence": 0,
            "evidence": ["未发现足够的 TTL、开放端口、NetBIOS 或 UPnP 特征；建议运行 Nmap 服务版本扫描或 -O 指纹识别。"],
        }

    # 置信度与第二名差距挂钩，避免把弱信号说得过满
    margin = top_score - second_score
    confidence = min(88, max(20, int(top_score * 0.7 + min(20, margin) * 0.6)))

    if specific_os:
        os_label = specific_os
    elif top_name == "Windows":
        if confidence >= 70:
            os_label = "Windows（NT 系列，推测 Win10/11 或 Windows Server）"
        else:
            os_label = "Windows 系统（推测）"
    elif top_name == "Linux":
        if confidence >= 70 and any("Ubuntu" in e for e in evidence):
            os_label = "Ubuntu Linux（SSH Banner 指纹）"
        elif confidence >= 65 and any("Debian" in e for e in evidence):
            os_label = "Debian Linux（SSH Banner 指纹）"
        else:
            os_label = "Linux 系统（推测）"
    elif top_name == "macOS":
        os_label = "macOS（推测，需排除类 Unix 服务特征）"
    else:
        os_label = "网络设备 / 嵌入式系统（推测）"

    if margin < 12 and not specific_os:
        os_label = f"{os_label.split('（')[0]} / 类 Unix 或其他系统（信号接近，置信度较低）" if top_name in ("Linux", "macOS") else os_label

    return {
        "os_name": os_label,
        "os_family": families.get(top_name, ""),
        "device_type": device_type,
        "confidence": confidence,
        "evidence": evidence[:14],
    }
