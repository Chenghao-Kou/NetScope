"""命令行工具参数 Schema 与命令构建器（CLI 工具箱后端）。

风险分级：
- safe：本机只读查询（ipconfig /all、arp -a、netstat -ano 等），直接执行；
- active：主动网络探测（ping、tracert、curl 等），执行前检查授权开关；
- disruptive：会改变本机网络状态（ipconfig /release、路由增删、ARP 清除等），强制二次确认。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .utils import sibling_tool


@dataclass
class ToolField:
    key: str
    label: str
    kind: str = "text"  # text | int | check | combo
    default: Any = ""
    choices: list[str] = field(default_factory=list)
    placeholder: str = ""
    help: str = ""


@dataclass
class ToolSpec:
    id: str
    name: str
    group: str
    description: str
    fields: list[ToolField]


@dataclass
class CliCommand:
    args: list[str]
    risk: str = "safe"  # safe | active | disruptive
    requires_confirmation: bool = False
    warnings: list[str] = field(default_factory=list)
    note: str = ""


TOOL_SPECS: list[ToolSpec] = [
    ToolSpec(
        "ping", "Ping (ICMP 连通与延迟)", "连通性测试", "测试目标 ICMP 可达性、往返延迟和 TTL（TTL 也可作为 OS 初筛线索）。",
        [
            ToolField("target", "目标 IP / 域名", "text", "", placeholder="如 192.168.0.1 或 baidu.com"),
            ToolField("count", "包数量 (-n)", "int", 4),
            ToolField("timeout_ms", "超时毫秒 (-w)", "int", 1000),
            ToolField("size", "负载字节 (-l)", "int", 0, help="ICMP 负载字节数，0 使用系统默认 32 字节"),
            ToolField("ttl", "TTL (-i)", "int", 0, help="IP 生存时间跳数，0 使用系统默认值"),
            ToolField("resolve", "解析主机名 (-a)", "check", False, help="反向解析目标 IP 对应的主机名，耗时稍长"),
            ToolField("forever", "持续 Ping (-t)", "check", False, help="持续发送直到点击“停止”手动终止"),
        ],
    ),
    ToolSpec(
        "tracert", "路由追踪 Tracert", "连通性测试", "逐跳追踪到达目标经过的路由节点。默认加 -d 不查反向 DNS，速度快很多。",
        [
            ToolField("target", "目标 IP / 域名", "text", "", placeholder="如 192.168.0.1 或 1.1.1.1"),
            ToolField("max_hops", "最大跳数 (-h)", "int", 30),
            ToolField("timeout_ms", "每跳超时 (-w)", "int", 1000, help="每跳等待响应的超时时间（毫秒）"),
            ToolField("no_dns", "不解析名 (-d)", "check", True, help="跳过节点域名反向解析可显著加快追踪速度"),
            ToolField("ipv6", "强制 IPv6 (-6)", "check", False),
        ],
    ),
    ToolSpec(
        "pathping", "路径延迟与丢包 Pathping", "连通性测试", "结合 tracert 与多轮延迟/丢包统计，耗时较长但更能定位哪一跳丢包。",
        [
            ToolField("target", "目标 IP / 域名", "text", ""),
            ToolField("queries", "每跳查询 (-q)", "int", 5, help="每一跳发送的探测包数量，用于统计丢包率"),
            ToolField("timeout_ms", "超时 (-w)", "int", 500, help="单包等待毫秒数"),
            ToolField("max_hops", "最大跳数 (-h)", "int", 30),
            ToolField("no_dns", "不解析名 (-d)", "check", True),
        ],
    ),
    ToolSpec(
        "nslookup", "DNS 记录查询 Nslookup", "DNS 与名称解析", "查询 A / AAAA / MX / NS / TXT / PTR 等记录，可指定自定义 DNS 服务器。",
        [
            ToolField("target", "查询域名或 IP", "text", "", placeholder="如 qq.com"),
            ToolField("record_type", "记录类型", "combo", "A", ["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "TXT", "SRV", "ANY"]),
            ToolField("server", "DNS 服务器", "text", "", placeholder="如 223.5.5.5（留空默认）", help="指定查询的 DNS 服务器地址，留空使用系统默认 DNS"),
            ToolField("debug", "调试信息 (-debug)", "check", False),
        ],
    ),
    ToolSpec(
        "curl", "HTTP / HTTPS 请求探测 (curl)", "Web 与服务探测", "探测内网 Web 服务响应头、状态码、标题与证书。默认忽略路由器常见自签证书。",
        [
            ToolField("url", "URL", "text", "http://", placeholder="http://192.168.0.1/ 或 https://..."),
            ToolField("head_only", "仅请求响应头 (-I)", "check", True),
            ToolField("insecure", "忽略自签/过期证书 (-k)", "check", True),
            ToolField("follow", "跟随重定向 (-L)", "check", True),
            ToolField("max_time", "超时秒数", "int", 10, help="--max-time：整个请求允许的最长秒数"),
            ToolField("verbose", "握手详情 (-v)", "check", False),
            ToolField("user_agent", "User-Agent", "text", "", placeholder="留空用 curl 默认 UA", help="自定义 HTTP User-Agent 请求头"),
        ],
    ),
    ToolSpec(
        "tcp_test", "TCP 端口连接测试 (Test-NetConnection)", "Web 与服务探测", "通过 PowerShell 固定模板测试指定主机 TCP 端口连通性，无需安装额外工具。",
        [
            ToolField("target", "目标 IP / 主机名", "text", "", placeholder="如 192.168.0.1"),
            ToolField("port", "TCP 端口", "int", 443),
            ToolField("skip_ping", "仅测端口 (Quiet)", "check", False, help="跳过 ICMP Ping 并只返回 True/False（-InformationLevel Quiet），简洁快速"),
        ],
    ),
    ToolSpec(
        "ipconfig", "IP 配置 Ipconfig", "本机网络状态", "查看 IP、掩码、网关、DNS 和网卡信息。更改 DHCP/DNS 缓存的选项会要求确认。",
        [
            ToolField("action", "操作", "combo", "显示完整配置 (/all)", ["显示完整配置 (/all)", "显示简要配置", "刷新 DNS 缓存 (/flushdns)", "重新注册 DNS (/registerdns)", "显示 DNS 缓存 (/displaydns)", "续订 DHCP (/renew，会短暂断网)", "释放 DHCP (/release，会断开该网卡网络)"]),
            ToolField("adapter", "网卡名称过滤", "text", "", placeholder="如 WLAN（可选）"),
        ],
    ),
    ToolSpec(
        "arp", "ARP 地址解析表", "本机网络状态", "查看本机 ARP 缓存（IP 到 MAC 映射）。主动 ARP 扫描请用内网主机页面。",
        [
            ToolField("action", "操作", "combo", "显示 ARP 表 (-a)", ["显示 ARP 表 (-a)", "显示详细信息 (-a -v)", "删除指定 IP 条目 (-d，需管理员)", "清空本机 ARP 缓存 (-d *)"]),
            ToolField("ip", "指定 IP（仅删除指定条目时使用）", "text", "", placeholder="如 192.168.0.1"),
            ToolField("iface", "指定接口 IP（-N，可选）", "text", "", placeholder="如 192.168.0.105"),
        ],
    ),
    ToolSpec(
        "netstat", "网络连接 Netstat", "本机网络状态", "原生 netstat 视图。本工具的“连接与接口”页面提供更友好的实时进程归属和筛选。",
        [
            ToolField("mode", "模式", "combo", "所有连接与监听，显示 PID (-ano)", ["所有连接与监听，显示 PID (-ano)", "仅活动连接 (-n)", "显示统计 (-s)", "显示路由表 (-r)", "显示可执行程序归属 (-bno，需管理员且较慢)", "按协议过滤 TCP (-ano -p TCP)", "按协议过滤 UDP (-ano -p UDP)"]),
            ToolField("interval", "刷新间隔秒数（0 表示只执行一次）", "int", 0),
        ],
    ),
    ToolSpec(
        "route", "路由表 Route", "本机网络状态", "查看本机 IPv4/IPv6 路由表，或手动添加静态路由（添加操作需管理员确认）。",
        [
            ToolField("action", "操作", "combo", "打印 IPv4 路由表", ["打印 IPv4 路由表", "打印全部路由表", "打印 IPv6 路由表", "添加临时静态路由 (add)"]),
            ToolField("dest", "目标网段（仅 add）", "text", "", placeholder="如 10.0.0.0"),
            ToolField("mask", "子网掩码（仅 add）", "text", "", placeholder="如 255.0.0.0"),
            ToolField("gateway", "下一跳网关（仅 add）", "text", "", placeholder="如 192.168.0.1"),
            ToolField("metric", "跃点数 metric（可选）", "int", 1),
        ],
    ),
    ToolSpec(
        "nbtstat", "NetBIOS 名称查询 Nbtstat", "本机网络状态", "查询远程主机的 NetBIOS 名称表（无需管理员权限，可辅助判断 Windows/Samba 主机名）。",
        [
            ToolField("mode", "查询方式", "combo", "查询远程主机名称表 (-A)", ["查询远程主机名称表 (-A)", "本机 NetBIOS 名称 (-n)", "本机 NetBIOS 缓存 (-c)", "NetBIOS 会话统计 (-s)"]),
            ToolField("target", "远程主机 IP（-A 模式必填）", "text", ""),
            ToolField("interval", "统计刷新间隔秒（仅 -s 且大于 0 时连续输出）", "int", 0),
        ],
    ),
    ToolSpec(
        "getmac", "本机 MAC 地址 Getmac", "本机网络状态", "列出本机物理网卡的 MAC 与传输名称。",
        [
            ToolField("verbose", "显示详细信息 (/v)", "check", True),
            ToolField("fmt", "输出格式 (/fo)", "combo", "TABLE", ["TABLE", "LIST", "CSV"]),
        ],
    ),
]

TOOL_MAP = {t.id: t for t in TOOL_SPECS}


def _clean_host(value: Any, label: str = "目标") -> str:
    s = str(value or "").strip()
    if not s or not re.fullmatch(r"[A-Za-z0-9._:%-]+", s):
        raise ValueError(f"{label}无效或为空：{s!r}（不能包含引号或空白字符）")
    return s


def _int_in(value: Any, low: int, high: int, label: str) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label}必须是整数。") from exc
    if n < low or n > high:
        raise ValueError(f"{label}必须在 {low} 到 {high} 之间（当前 {n}）。")
    return n


def build_cli_command(tool_id: str, values: dict[str, Any], nmap_path: str = "") -> CliCommand:
    spec = TOOL_MAP.get(tool_id)
    if not spec:
        raise ValueError(f"未知的命令行工具：{tool_id}")
    v = values

    if tool_id == "ping":
        target = _clean_host(v.get("target"), "Ping 目标")
        args = ["ping"]
        if ":" not in target:
            args.append("-4")
        else:
            args.append("-6")
        count = _int_in(v.get("count", 4), 1, 10000, "包数量")
        timeout = _int_in(v.get("timeout_ms", 1000), 100, 60000, "超时时间")
        if v.get("forever"):
            args.append("-t")
            count = 4  # -t 下不使用 -n
        else:
            args.extend(["-n", str(count)])
        args.extend(["-w", str(timeout)])
        size = _int_in(v.get("size", 0), 0, 65500, "负载大小")
        if size > 0:
            args.extend(["-l", str(size)])
        ttl = _int_in(v.get("ttl", 0), 0, 255, "TTL")
        if ttl > 0:
            args.extend(["-i", str(ttl)])
        if v.get("resolve"):
            args.append("-a")
        args.append(target)
        note = "已勾选持续 Ping (-t)，需要点击“停止”结束。" if v.get("forever") else ""
        return CliCommand(args, risk="active", note=note)

    if tool_id == "tracert":
        target = _clean_host(v.get("target"), "目标")
        args = ["tracert"]
        if v.get("ipv6"):
            args.append("-6")
        if v.get("no_dns", True):
            args.append("-d")
        args.extend(["-h", str(_int_in(v.get("max_hops", 30), 1, 255, "最大跳数"))])
        args.extend(["-w", str(_int_in(v.get("timeout_ms", 1000), 100, 60000, "超时"))])
        args.append(target)
        return CliCommand(args, risk="active")

    if tool_id == "pathping":
        target = _clean_host(v.get("target"), "目标")
        args = ["pathping"]
        if v.get("no_dns", True):
            args.append("-d")
        args.extend(["-q", str(_int_in(v.get("queries", 5), 1, 500, "查询次数"))])
        args.extend(["-w", str(_int_in(v.get("timeout_ms", 500), 100, 60000, "超时"))])
        args.extend(["-h", str(_int_in(v.get("max_hops", 30), 1, 255, "最大跳数"))])
        args.append(target)
        return CliCommand(args, risk="active", note="Pathping 默认统计周期较长，界面停止按钮可随时结束。")

    if tool_id == "nslookup":
        target = _clean_host(v.get("target"), "查询名称")
        rtype = str(v.get("record_type", "A")).upper()
        if rtype not in ("A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "TXT", "SRV", "ANY"):
            raise ValueError("不支持的 DNS 记录类型。")
        args = ["nslookup", "-timeout=3", "-retry=1", f"-type={rtype}"]
        if v.get("debug"):
            args.append("-debug")
        args.append(target)
        server = str(v.get("server", "")).strip()
        if server:
            args.append(_clean_host(server, "DNS 服务器"))
        return CliCommand(args, risk="active")

    if tool_id == "curl":
        url = str(v.get("url", "")).strip()
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise ValueError("请输入合法的 http:// 或 https:// URL（例如 http://192.168.0.1/）。")
        exe = "curl.exe"
        args = [exe]
        if v.get("head_only", True):
            args.append("-I")
        if v.get("insecure", True):
            args.append("-k")
        if v.get("follow", True):
            args.append("-L")
        args.extend(["--max-time", str(_int_in(v.get("max_time", 10), 1, 300, "最长耗时"))])
        if v.get("verbose"):
            args.append("-v")
        ua = str(v.get("user_agent", "")).strip()
        if ua:
            if "\r" in ua or "\n" in ua:
                raise ValueError("User-Agent 不能包含换行。")
            args.extend(["-A", ua])
        args.append(url)
        return CliCommand(args, risk="active")

    if tool_id == "tcp_test":
        target = _clean_host(v.get("target"), "目标")
        port = _int_in(v.get("port", 443), 1, 65535, "端口")
        if v.get("skip_ping"):
            script = f"Test-NetConnection -ComputerName '{target}' -Port {port} -InformationLevel Quiet -WarningAction SilentlyContinue"
        else:
            script = f"Test-NetConnection -ComputerName '{target}' -Port {port} -InformationLevel Detailed -WarningAction SilentlyContinue"
        return CliCommand(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            risk="active",
            note="Test-NetConnection 输出中文取决于系统编码；返回 True/TcpTestSucceeded=True 表示端口开放。",
        )

    if tool_id == "ipconfig":
        action = str(v.get("action", "显示完整配置 (/all)"))
        adapter = str(v.get("adapter", "")).strip()
        if "\n" in adapter:
            raise ValueError("适配器名称不能包含换行。")
        args = ["ipconfig"]
        if "flushdns" in action:
            args.append("/flushdns")
            return CliCommand(args, risk="safe", warnings=["将清空本机 DNS 解析缓存，不影响网络连通性。"])
        if "registerdns" in action:
            args.append("/registerdns")
            return CliCommand(args, risk="disruptive", requires_confirmation=True, warnings=["/registerdns 会刷新 DHCP 租约并向 DNS 服务器重新注册，通常需要管理员权限。"])
        if "displaydns" in action:
            args.append("/displaydns")
        elif "/renew" in action:
            args.append("/renew")
            return CliCommand(args, risk="disruptive", requires_confirmation=True, warnings=["DHCP /renew 会重新获取租约，可能导致对应网络接口短暂中断或 IP 变化。"])
        elif "/release" in action:
            args.append("/release")
            return CliCommand(args, risk="disruptive", requires_confirmation=True, warnings=["DHCP /release 会释放 IP 地址并断开该网卡网络连接，直到重新获取或重连！"])
        elif "简要" in action:
            pass
        else:
            args.append("/all")
        if adapter:
            if len(args) == 1 or args[1] == "/all":
                args.append(adapter)
            else:
                raise ValueError("适配器名称过滤仅适用于显示配置模式。")
        return CliCommand(args, risk="safe")

    if tool_id == "arp":
        action = str(v.get("action", "显示 ARP 表 (-a)"))
        args = ["arp"]
        if "清空" in action:
            args.extend(["-d", "*"])
            return CliCommand(args, risk="disruptive", requires_confirmation=True, warnings=["将清空本机 ARP 缓存并需要管理员权限；随后访问各主机时会重新广播 ARP，可能引起短暂延迟。"])
        if "删除指定" in action:
            ip = _clean_host(v.get("ip"), "要删除的 IP")
            args.extend(["-d", ip])
            return CliCommand(args, risk="disruptive", requires_confirmation=True, warnings=[f"将从 ARP 表删除 {ip} 的映射（需管理员权限）。"])
        args.append("-a")
        ip_filter = str(v.get("ip", "")).strip()
        iface = str(v.get("iface", "")).strip()
        if ip_filter:
            args.append(_clean_host(ip_filter, "过滤 IP"))
        if iface:
            args.extend(["-N", _clean_host(iface, "接口 IP")])
        if "详细" in action:
            args.append("-v")
        return CliCommand(args, risk="safe")

    if tool_id == "netstat":
        mode = str(v.get("mode", "所有连接与监听，显示 PID (-ano)"))
        args = ["netstat"]
        if "(-s)" in mode:
            args.append("-s")
        elif "(-r)" in mode:
            args.append("-r")
        elif "(-bno" in mode:
            args.extend(["-b", "-n", "-o"])
        elif "-p TCP" in mode:
            args.extend(["-a", "-n", "-o", "-p", "TCP"])
        elif "-p UDP" in mode:
            args.extend(["-a", "-n", "-o", "-p", "UDP"])
        elif "(-n)" in mode:
            args.extend(["-n", "-o"])
        else:
            args.extend(["-a", "-n", "-o"])
        interval = _int_in(v.get("interval", 0), 0, 3600, "刷新间隔")
        if interval > 0:
            args.append(str(interval))
        note = "已设置连续刷新间隔，可在界面点击停止结束。" if interval > 0 else ""
        return CliCommand(args, risk="safe", note=note)

    if tool_id == "route":
        action = str(v.get("action", "打印 IPv4 路由表"))
        args = ["route"]
        if "IPv6" in action:
            args.extend(["-6", "print"])
        elif "全部" in action:
            args.append("print")
        elif "添加" in action:
            dest = _clean_host(v.get("dest"), "目标网段")
            mask = _clean_host(v.get("mask"), "子网掩码")
            gateway = _clean_host(v.get("gateway"), "网关")
            metric = _int_in(v.get("metric", 1), 1, 9999, "metric")
            args.extend(["add", dest, "mask", mask, gateway, "metric", str(metric)])
            return CliCommand(args, risk="disruptive", requires_confirmation=True, warnings=[f"将向系统路由表添加临时路由 {dest} -> {gateway}（重启后失效，需管理员权限）。错误路由可能影响网络访问。"])
        else:
            args.extend(["-4", "print"])
        return CliCommand(args, risk="safe")

    if tool_id == "nbtstat":
        mode = str(v.get("mode", "查询远程主机名称表 (-A)"))
        if "-A" in mode:
            target = _clean_host(v.get("target"), "远程主机 IP")
            return CliCommand(["nbtstat", "-A", target], risk="active")
        if "(-n)" in mode:
            return CliCommand(["nbtstat", "-n"], risk="safe")
        if "(-c)" in mode:
            return CliCommand(["nbtstat", "-c"], risk="safe")
        args = ["nbtstat", "-s"]
        interval = _int_in(v.get("interval", 0), 0, 3600, "间隔")
        if interval > 0:
            args.append(str(interval))
        return CliCommand(args, risk="safe", note="连续输出统计时可点击停止结束。" if interval > 0 else "")

    if tool_id == "getmac":
        args = ["getmac"]
        if v.get("verbose", True):
            args.append("/v")
        fmt = str(v.get("fmt", "TABLE")).upper()
        if fmt not in ("TABLE", "LIST", "CSV"):
            fmt = "TABLE"
        args.extend(["/fo", fmt])
        return CliCommand(args, risk="safe")

    raise ValueError(f"未实现的工具：{tool_id}")


def format_command_display(args: list[str]) -> str:
    import subprocess

    return subprocess.list2cmdline(args)


def check_cli_availability(nmap_path: str = "") -> dict[str, str]:
    names = {
        "ping": "ping.exe",
        "tracert": "tracert.exe",
        "pathping": "pathping.exe",
        "nslookup": "nslookup.exe",
        "curl": "curl.exe",
        "powershell": "powershell.exe",
        "ipconfig": "ipconfig.exe",
        "arp": "arp.exe",
        "netstat": "netstat.exe",
        "route": "route.exe",
        "nbtstat": "nbtstat.exe",
        "getmac": "getmac.exe",
        "nmap": nmap_path,
    }
    import shutil

    result: dict[str, str] = {}
    for key, exe in names.items():
        if key == "nmap":
            result[key] = exe if exe else ""
        else:
            result[key] = shutil.which(exe) or ""
    try:
        from .vuln_scan import find_fscan, find_nuclei

        result["nuclei"] = find_nuclei()
        result["fscan"] = find_fscan()
    except Exception:
        pass
    return result
