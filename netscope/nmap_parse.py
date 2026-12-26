from __future__ import annotations

import datetime as dt
import xml.etree.ElementTree as ET
from pathlib import Path

from .models import HostInfo, NmapReport, PortInfo
from .utils import normalize_mac

DEVICE_TYPE_MAP = {
    "general purpose": "通用主机",
    "router": "路由器",
    "switch": "交换机",
    "wireless-ap": "无线 AP",
    "firewall": "防火墙",
    "printer": "打印机",
    "webcam": "网络摄像头",
    "storage-misc": "NAS / 存储",
    "phone": "手机 / IP 电话",
    "game console": "游戏主机",
    "media device": "媒体设备",
    "terminal": "终端设备",
    "power-management": "UPS / 电源设备",
}


def _format_script_tree(elem: ET.Element, depth: int = 0) -> str:
    lines: list[str] = []
    key = elem.get("key") or ""
    output = (elem.get("output") or "").strip()
    pad = "  " * depth
    if key or output:
        if key and output:
            lines.append(f"{pad}{key}: {output}")
        elif key:
            lines.append(f"{pad}{key}")
        elif output:
            lines.append(f"{pad}{output}")
    for child in elem:
        if child.tag == "elem":
            ckey = child.get("key") or ""
            ctext = (child.text or "").strip()
            if ckey:
                lines.append(f"{pad}  {ckey}: {ctext}")
            elif ctext:
                lines.append(f"{pad}  {ctext}")
        elif child.tag == "table":
            sub = _format_script_tree(child, depth + 1)
            if sub:
                lines.append(sub)
    return "\n".join(line for line in lines if line.strip())


_HEX_SEQ_RE = None


def _unescape_nmap_hex(text: str) -> str:
    """Nmap escapes non-ASCII bytes inside XML attribute values as literal \\xHH; decode contiguous runs."""
    import re

    def _conv(m) -> str:
        raw_hex = m.group(0).replace("\\x", "")
        b = bytes.fromhex(raw_hex)
        try:
            return b.decode("utf-8")
        except UnicodeDecodeError:
            return b.decode("cp936", errors="replace")

    return re.sub(r"(?:\\x[0-9A-Fa-f]{2})+", _conv, text)


def _script_text(script: ET.Element) -> str:
    out = _unescape_nmap_hex((script.get("output") or "").strip())
    tables: list[str] = []
    for child in script:
        if child.tag == "table":
            s = _format_script_tree(child, 1)
            if s:
                tables.append(s)
        elif child.tag == "elem":
            k = child.get("key") or ""
            v = (child.text or "").strip()
            if v:
                tables.append(f"{k + ': ' if k else ''}{v}")
    if tables:
        detail = "\n".join(tables)
        return f"{out}\n{detail}" if out and detail.strip() not in out else (out or detail)
    return out


def parse_nmap_xml(source: str | Path, include_down: bool = False) -> NmapReport:
    if isinstance(source, Path) or (isinstance(source, str) and not source.lstrip().startswith("<")):
        root = ET.parse(str(source)).getroot()
        raw_path = str(Path(source).resolve())
    else:
        raw = source.encode("utf-8") if isinstance(source, str) else bytes(source)
        root = ET.fromstring(raw)
        raw_path = ""

    if root.tag != "nmaprun":
        raise ValueError(f"不是有效的 Nmap XML 文件（根节点为 {root.tag}）")

    report = NmapReport(
        command=root.get("args", ""),
        start=root.get("startstr", ""),
        version=root.get("version", ""),
        raw_xml_path=raw_path,
    )
    if not report.start and root.get("start", "").isdigit():
        report.start = dt.datetime.fromtimestamp(int(root.get("start", "0"))).strftime("%Y-%m-%d %H:%M:%S")

    finished = root.find("./runstats/finished")
    if finished is not None:
        report.end = finished.get("timestr", "") or (
            dt.datetime.fromtimestamp(int(finished.get("time", "0"))).strftime("%Y-%m-%d %H:%M:%S")
            if finished.get("time", "").isdigit()
            else ""
        )
        report.summary = finished.get("summary", "")

    for h in root.findall("host"):
        status_el = h.find("status")
        state = status_el.get("state", "unknown") if status_el is not None else "unknown"
        report.total_records += 1
        if state != "up":
            report.down_records += 1
            if not include_down:
                continue

        ip = ""
        mac = ""
        vendor = ""
        for addr in h.findall("address"):
            atype = addr.get("addrtype", "")
            if atype in ("ipv4", "ipv6") and not ip:
                ip = addr.get("addr", "")
            elif atype == "mac":
                mac = normalize_mac(addr.get("addr", ""))
                vendor = addr.get("vendor", "") or ""
        if not ip:
            continue

        hostname = ""
        for hn in h.findall("./hostnames/hostname"):
            if hn.get("name"):
                hostname = hn.get("name", "")
                if hn.get("type") == "user":
                    break

        latency_ms = None
        times_el = h.find("times")
        if times_el is not None and times_el.get("srtt"):
            try:
                latency_ms = round(int(times_el.get("srtt", "0")) / 1000.0, 2)
            except ValueError:
                pass

        host = HostInfo(
            ip=ip,
            mac=mac,
            vendor=vendor,
            hostname=hostname,
            status=state,
            latency_ms=latency_ms,
            sources=["nmap"],
        )
        if status_el is not None and status_el.get("reason"):
            host.os_evidence.append(f"Nmap 存活判定依据：{status_el.get('reason')}")

        extra = h.find("./ports/extraports")
        if extra is not None:
            count = extra.get("count", "0")
            st = extra.get("state", "")
            reasons = ", ".join(f"{er.get('reason')}:{er.get('count')}" for er in extra.findall("extrareasons"))
            host.filtered_summary = f"{count} {st}" + (f" ({reasons})" if reasons else "")

        ostype_votes: list[str] = []
        for p in h.findall("./ports/port"):
            try:
                port_id = int(p.get("portid", "0"))
            except ValueError:
                continue
            st_el = p.find("state")
            p_state = st_el.get("state", "unknown") if st_el is not None else "unknown"
            reason = st_el.get("reason", "") if st_el is not None else ""
            s_el = p.find("service")
            scripts: dict[str, str] = {}
            for sc in p.findall("script"):
                sid = sc.get("id", "")
                if sid:
                    scripts[sid] = _script_text(sc)
            pi = PortInfo(
                port=port_id,
                protocol=(p.get("protocol", "tcp") or "tcp").lower(),
                state=p_state,
                service=s_el.get("name", "") if s_el is not None else "",
                product=s_el.get("product", "") if s_el is not None else "",
                version=s_el.get("version", "") if s_el is not None else "",
                extra_info=s_el.get("extrainfo", "") if s_el is not None else "",
                reason=reason,
                scripts=scripts,
                source="nmap",
            )
            if s_el is not None:
                pi.cpe = [c.text.strip() for c in s_el.findall("cpe") if c.text and c.text.strip()]
            if s_el is not None and s_el.get("ostype"):
                ostype_votes.append(s_el.get("ostype", ""))
                if "windows" in s_el.get("ostype", "").lower() and port_id in (135, 139, 445, 3389):
                    pass
            host.ports.append(pi)

        # 主机级 NSE 脚本输出（如 smb-os-discovery、nbstat、ssh-hostkey）
        host_scripts: dict[str, str] = {}
        for sc in h.findall("./hostscript/script"):
            sid = sc.get("id", "")
            if sid:
                host_scripts[sid] = _script_text(sc)
        host.scripts.update(host_scripts)

        os_el = h.find("os")
        if os_el is not None:
            matches = sorted(os_el.findall("osmatch"), key=lambda m: int(m.get("accuracy", "0") or 0), reverse=True)
            if matches:
                best = matches[0]
                host.os_name = best.get("name", "")
                host.os_accuracy = int(best.get("accuracy", "0") or 0)
                host.os_confidence = host.os_accuracy
                for m in matches[:4]:
                    host.os_evidence.append(f"Nmap OS 指纹候选：{m.get('name')}（匹配度 {m.get('accuracy')}%）")
                cls = best.find("osclass")
                if cls is None:
                    classes = os_el.findall("osclass")
                    cls = classes[0] if classes else None
                if cls is not None:
                    host.os_family = cls.get("osfamily", "") or cls.get("vendor", "")
                    raw_type = cls.get("type", "")
                    host.device_type = DEVICE_TYPE_MAP.get(raw_type, raw_type or host.device_type)
                    osgen = cls.get("osgen", "")
                    if osgen and osgen not in host.os_name:
                        host.os_evidence.append(f"系统代际推测：{osgen} / 厂商 {cls.get('vendor', '')} / 类型 {raw_type}")

        # smb-os-discovery 比启发式更准确，且不需管理员权限
        smb_out = host_scripts.get("smb-os-discovery", "")
        if smb_out and host.os_accuracy is None:
            for line in smb_out.splitlines():
                low = line.strip().lower()
                if low.startswith("os:"):
                    val = line.split(":", 1)[1].strip()
                    if val and val.upper() != "UNKNOWN":
                        host.os_name = f"{val}（smb-os-discovery 实测）"
                        host.os_confidence = 92
                        host.os_family = "Windows" if "windows" in val.lower() else host.os_family
                        host.os_evidence.append(f"SMB OS Discovery：{val}")
                if low.startswith("computer name:"):
                    val = line.split(":", 1)[1].strip()
                    if val and not host.hostname:
                        host.hostname = val

        nbstat_out = host_scripts.get("nbstat", "")
        if nbstat_out:
            host.os_evidence.append("Nmap nbstat：NetBIOS 节点信息已获取（详情见脚本输出）")

        if not host.os_name and ostype_votes:
            uniq = sorted(set(v for v in ostype_votes if v and v.lower() != "unknown"))
            if uniq:
                host.os_name = f"{uniq[0]}（服务 Banner 提示）"
                host.os_confidence = 65
                if "windows" in uniq[0].lower():
                    host.os_family = "Windows"
                elif "linux" in uniq[0].lower():
                    host.os_family = "Linux"
                host.os_evidence.append(f"服务指纹 ostype 投票：{', '.join(uniq[:3])}")

        for sid in ("http-title", "ssl-cert", "ssh2-enum-algos", "banner"):
            combined = "\n".join(p.scripts.get(sid, "") for p in host.ports if sid in p.scripts)
            if combined and sid == "http-title" and not host.hostname:
                first = combined.strip().splitlines()[0][:60] if combined.strip() else ""
                if first and not host.device_type:
                    host.device_type = "Web / HTTP 设备"

        uptime_el = h.find("uptime")
        if uptime_el is not None and uptime_el.get("seconds", "").isdigit():
            secs = int(uptime_el.get("seconds", "0"))
            host.os_evidence.append(f"Nmap 估算在线时长：{secs // 86400} 天 {(secs % 86400) // 3600} 小时")

        report.hosts.append(host)

    if not report.summary:
        report.summary = f"解析完成：{len(report.hosts)} 台在线主机"
    return report
