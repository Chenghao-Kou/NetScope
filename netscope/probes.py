from __future__ import annotations

import random
import socket
import struct
import time
from dataclasses import dataclass, field

from .utils import normalize_mac, run_capture


@dataclass
class PingResult:
    ip: str
    alive: bool = False
    rtt_ms: float | None = None
    ttl: int | None = None
    raw: str = ""
    error: str = ""


def parse_ping_output(text: str, target: str = "") -> PingResult:
    upper = text.upper()
    ttl_match = __import__("re").search(r"\bTTL\s*=\s*(\d+)", text, __import__("re").I)
    alive = bool(ttl_match) or ("BYTES=" in upper and ("TIME" in upper) and "UNREACHABLE" not in upper)
    ttls = [int(m.group(1)) for m in __import__("re").finditer(r"\bTTL\s*=\s*(\d+)", text, __import__("re").I)]
    times = [
        float(m.group(1))
        for m in __import__("re").finditer(r"(?:time|时间)\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms", text, __import__("re").I)
    ]
    if "<1ms" in text.lower() or "时间<1" in text:
        times.append(0.8)
    rtt = round(sum(times) / len(times), 2) if times else None
    return PingResult(
        ip=target,
        alive=alive,
        rtt_ms=rtt,
        ttl=ttls[0] if ttls else None,
        raw=text,
        error="" if alive else text.strip().splitlines()[-1][:120] if text.strip() else "无响应",
    )


def ping_host(target: str, timeout_ms: int = 700, count: int = 1) -> PingResult:
    timeout_ms = max(100, min(int(timeout_ms), 10000))
    count = max(1, min(int(count), 10))
    is_v6 = ":" in target
    args = ["ping", "-n", str(count), "-w", str(timeout_ms)]
    if is_v6:
        args.append("-6")
    else:
        args.append("-4")
    args.append(target)
    timeout_sec = (timeout_ms / 1000.0) * count + 3.0
    code, out, err = run_capture(args, timeout=timeout_sec)
    merged = (out or "") + ("\n" + err if err else "")
    result = parse_ping_output(merged, target)
    if result.rtt_ms is None and result.alive:
        result.rtt_ms = 1.0
    if code not in (0, 1) and not result.alive and not result.error:
        result.error = f"ping 退出码 {code}"
    return result


def _tcp_probe_state(target: str, port: int, timeout: float) -> tuple[str, float | None]:
    started = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET6 if ":" in target else socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            rc = sock.connect_ex((target, port))
        rtt = round((time.perf_counter() - started) * 1000, 2)
        if rc == 0:
            return "open", rtt
        if rc in (10061, 111, 61):  # ECONNREFUSED: 主机在线但端口关闭
            return "closed", rtt
        return "filtered", rtt
    except ConnectionRefusedError:
        return "closed", round((time.perf_counter() - started) * 1000, 2)
    except OSError:
        return "filtered", None


def tcp_ping(
    target: str,
    ports: tuple[int, ...] = (445, 80, 443, 22, 3389),
    timeout: float = 0.3,
) -> tuple[bool, float | None, list[int]]:
    open_hints: list[int] = []
    for port in ports:
        state, rtt = _tcp_probe_state(target, port, timeout)
        if state == "open":
            open_hints.append(port)
            return True, rtt, open_hints
        if state == "closed":
            return True, rtt, open_hints
    return False, None, open_hints


def _skip_dns_name(data: bytes, offset: int) -> int:
    length = len(data)
    while offset < length:
        size = data[offset]
        if size == 0:
            return offset + 1
        if (size & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + size
    return length


def netbios_status(ip: str, timeout: float = 0.7) -> dict:
    """Unprivileged UDP/137 node status query; returns names, workgroup and often MAC."""
    result: dict = {"names": [], "workgroup": "", "mac": "", "server_service": False}
    name_bytes = b"*" + b" " * 15
    encoded = bytearray()
    for b in name_bytes:
        encoded.append(((b >> 4) & 0xF) + ord("A"))
        encoded.append((b & 0xF) + ord("A"))
    encoded.append(0)
    tid = random.randint(1, 0xFFFE)
    packet = struct.pack("!HHHHHH", tid, 0x0000, 1, 0, 0, 0) + bytes([0x20]) + bytes(encoded) + b"\x00" + struct.pack("!HH", 0x0021, 0x0001)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(packet, (ip, 137))
        data, _ = sock.recvfrom(4096)
    except OSError:
        return result
    finally:
        sock.close()

    if len(data) < 13 or struct.unpack("!H", data[:2])[0] != tid:
        return result
    ancount = struct.unpack("!H", data[6:8])[0]
    if ancount < 1:
        return result

    off = 12
    # 跳过问题段
    off = _skip_dns_name(data, off) + 4
    for _ in range(min(ancount, 4)):
        if off >= len(data):
            break
        off = _skip_dns_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _, _, rdlength = struct.unpack("!HHIH", data[off : off + 10])
        off += 10
        rdata = data[off : off + rdlength]
        off += rdlength
        if rtype != 0x0021 or not rdata:
            continue
        num_names = rdata[0]
        for idx in range(min(num_names, 32)):
            start = 1 + idx * 18
            if start + 18 > len(rdata):
                break
            raw_name = rdata[start : start + 15].decode("ascii", errors="ignore").strip()
            suffix = rdata[start + 15]
            flags = struct.unpack("!H", rdata[start + 16 : start + 18])[0]
            if raw_name and all(32 <= ord(c) < 127 or ord(c) > 127 for c in raw_name):
                if raw_name not in result["names"] and not (flags & 0x80 and suffix == 0x1C):
                    result["names"].append(raw_name)
                is_group = bool(flags & 0x8000)
                if not is_group and suffix == 0x00 and not result["workgroup"]:
                    # 个人计算机名通常是第一个 00 唯一名；工作组后续再按 <00> GROUP 判断
                    pass
                if is_group and suffix in (0x00, 0x1E):
                    result["workgroup"] = raw_name
                if not is_group and suffix == 0x20:
                    result["server_service"] = True
        mac_start = 1 + num_names * 18
        if mac_start + 6 <= len(rdata):
            mac = normalize_mac(rdata[mac_start : mac_start + 6].hex())
            if mac:
                result["mac"] = mac
    if not result["workgroup"]:
        for name in result["names"]:
            if name and name != result["names"][0]:
                result["workgroup"] = name
                break
    return result


def ssdp_discover(bind_ip: str = "0.0.0.0", timeout: float = 2.0, stop_event=None) -> dict[str, dict]:
    """UPnP/SSDP multicast discovery. Requires no admin privileges."""
    found: dict[str, dict] = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode("ascii")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if bind_ip and bind_ip != "0.0.0.0":
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(bind_ip))
        sock.settimeout(0.25)
        try:
            sock.bind((bind_ip or "0.0.0.0", 0))
        except OSError:
            sock.bind(("", 0))
        destination = ("239.255.255.250", 1900)
        for _ in range(2):
            try:
                sock.sendto(msg, destination)
            except OSError:
                pass

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if stop_event is not None and stop_event.is_set():
                break
            try:
                data, addr = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", errors="ignore")
            headers: dict[str, str] = {}
            for line in text.splitlines()[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            ip = addr[0]
            entry = found.setdefault(ip, {"server": "", "st": set(), "location": "", "usn": ""})
            if headers.get("server"):
                entry["server"] = headers["server"][:160]
            if headers.get("st"):
                entry["st"].add(headers["st"])
            if headers.get("location") and not entry["location"]:
                entry["location"] = headers["location"]
            if headers.get("usn") and not entry["usn"]:
                entry["usn"] = headers["usn"]
    finally:
        sock.close()

    for entry in found.values():
        entry["st"] = sorted(entry["st"])[:8]
    return found


def _dns_encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.strip(".").split("."):
        raw = label.encode("utf-8")[:63]
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _dns_read_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    if depth > 10:
        return "", offset
    labels: list[str] = []
    next_off = offset
    jumped = False
    while offset < len(data):
        size = data[offset]
        if size == 0:
            if not jumped:
                next_off = offset + 1
            return ".".join(labels), next_off
        if (size & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                return ".".join(labels), offset + 2
            ptr = ((size & 0x3F) << 8) | data[offset + 1]
            suffix, _ = _dns_read_name(data, ptr, depth + 1)
            if suffix:
                labels.append(suffix)
            if not jumped:
                next_off = offset + 2
            return ".".join(labels), next_off
        offset += 1
        if offset + size > len(data):
            return ".".join(labels), len(data)
        labels.append(data[offset : offset + size].decode("utf-8", errors="replace"))
        offset += size
        next_off = offset
    return ".".join(labels), next_off


def mdns_discover(timeout: float = 2.0, stop_event=None) -> dict[str, dict]:
    """Bonjour/mDNS discovery with QU (unicast-response) bit; no admin required.

    Returns per-IP hostnames, advertised service instances and model strings.
    """
    queries = [
        "_services._dns-sd._udp.local",
        "_workstation._tcp.local",
        "_device-info._tcp.local",
        "_http._tcp.local",
        "_ssh._tcp.local",
        "_smb._tcp.local",
        "_ipp._tcp.local",
        "_printer._tcp.local",
        "_airplay._tcp.local",
    ]
    packets = []
    for qname in queries:
        # qclass 0x8001 = IN + QU 位，要求响应方单播回传到本临时端口
        packets.append(struct.pack("!HHHHHH", random.randint(1, 0xFFFE), 0x0000, 1, 0, 0, 0) + _dns_encode_name(qname) + struct.pack("!HH", 12, 0x8001))

    found: dict[str, dict] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", 0))
        sock.settimeout(0.25)
        destination = ("224.0.0.251", 5353)
        for p in packets:
            try:
                sock.sendto(p, destination)
            except OSError:
                pass

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if stop_event is not None and stop_event.is_set():
                break
            try:
                data, addr = sock.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            qd, an, ns, ar = struct.unpack("!HHHH", data[4:12])
            off = 12
            for _ in range(qd):
                _, off = _dns_read_name(data, off)
                off += 4
            ip = addr[0]
            entry = found.setdefault(ip, {"hostnames": [], "instances": [], "model": "", "txt": [], "services": []})
            all_rr_names: list[str] = []
            txt_values: list[str] = []
            for _ in range(min(an + ns + ar, 300)):
                if off >= len(data):
                    break
                owner, off = _dns_read_name(data, off)
                if off + 10 > len(data):
                    break
                rtype, _, _, rdlength = struct.unpack("!HHIH", data[off : off + 10])
                rdata_off = off + 10
                off = rdata_off + rdlength
                if off > len(data):
                    break
                owner_clean = owner.lower()
                if owner_clean.endswith(".local") and not owner_clean.startswith("_") and rtype in (1, 28, 33):
                    short = owner[:-6] if owner.endswith(".local") else owner
                    if short and short not in entry["hostnames"] and not short[0].isdigit():
                        entry["hostnames"].append(short)
                if rtype == 1 and rdlength == 4:
                    # A 记录的 owner 是对应机器的 .local 主机名
                    short = owner[:-6] if owner.endswith(".local") else owner
                    if short and short not in entry["hostnames"]:
                        entry["hostnames"].append(short)
                elif rtype == 12:
                    ptr_name, _ = _dns_read_name(data, rdata_off)
                    short_inst = ptr_name.split("._")[0]
                    if short_inst and short_inst not in entry["instances"] and short_inst != "services":
                        entry["instances"].append(short_inst)
                    for svc_prefix in ("_http", "_ssh", "_smb", "_ipp", "_airplay", "_workstation", "_device-info"):
                        if svc_prefix in ptr_name and svc_prefix not in entry["services"]:
                            entry["services"].append(svc_prefix)
                elif rtype == 16:
                    t = rdata_off
                    end_t = min(rdata_off + rdlength, len(data))
                    while t < end_t:
                        ln = data[t]
                        t += 1
                        if t + ln > end_t:
                            break
                        s = data[t : t + ln].decode("utf-8", errors="ignore")
                        t += ln
                        if len(txt_values) < 12 and s:
                            txt_values.append(s[:80])
                        if s.lower().startswith(("model=", "ty=", "product=")):
                            val = s.split("=", 1)[1].strip('"')
                            if val and not entry["model"]:
                                entry["model"] = val[:80]
            for s in txt_values:
                if s not in entry["txt"]:
                    entry["txt"].append(s)
            _ = all_rr_names
    finally:
        sock.close()
    return found
