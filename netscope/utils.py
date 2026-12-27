from __future__ import annotations

import ctypes
import ipaddress
import locale
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
LOCAL_MAC_PREFIXES = {2, 6, 10, 14}


def decode_console(data: bytes) -> str:
    if not data:
        return ""
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    # Windows 原生命令（ipconfig/ping/arp/netstat）使用 OEM 代码页，而不是 Python UTF-8 模式下的 preferredencoding
    if os.name == "nt":
        try:
            oem_cp = int(ctypes.windll.kernel32.GetOEMCP())
            if oem_cp:
                try:
                    return data.decode(f"cp{oem_cp}")
                except (UnicodeDecodeError, LookupError):
                    pass
        except Exception:
            pass
    try:
        return data.decode("mbcs", errors="replace") if os.name == "nt" else data.decode(locale.getpreferredencoding(False) or "utf-8", errors="replace")
    except (LookupError, UnicodeDecodeError):
        return data.decode("utf-8", errors="replace")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def is_admin() -> bool:
    if os.name != "nt":
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    if os.name != "nt":
        return False
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = subprocess.list2cmdline(sys.argv[1:])
    else:
        exe = sys.executable
        script = str(Path(sys.argv[0]).resolve())
        params = subprocess.list2cmdline([script, *sys.argv[1:]])
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, str(Path.cwd()), 1)
    return int(rc) > 32


def find_nmap(custom_path: str = "") -> str:
    """定位 nmap.exe：用户指定路径 → 随包路径 → 常见安装目录 → 最后才查 PATH。

    性能原因（v1.2.1）：`shutil.which()` 每次遍历整个 PATH（实测 ~40ms），旧实现把它放在所有本地候选之前，
    导致 `ctx.nmap_path`、顶栏状态刷新、设置页刷新等高频调用每次都白等 40ms。本地命中即返回后降至 <1ms。
    """

    def _local_candidates() -> list[str]:
        items: list[str] = []
        if custom_path:
            items.append(custom_path)
            if Path(custom_path).is_dir():
                items.append(str(Path(custom_path) / ("nmap.exe" if os.name == "nt" else "nmap")))
        # 用户目录（工具管理/独立更新）优先于随包版本
        try:
            from .config import APP_DATA_DIR as _appdata

            items.append(str(_appdata / "tools" / "nmap" / "nmap.exe"))
        except Exception:
            pass
        # 打包后优先使用随 exe 一起分发的 nmap\nmap.exe，保证跨电脑开箱即用
        if getattr(sys, "frozen", False):
            exe_dir = Path(sys.executable).resolve().parent
            items.append(str(exe_dir / "nmap" / "nmap.exe"))
            items.append(str(exe_dir / "_internal" / "nmap" / "nmap.exe"))
        else:
            items.append(str(Path(__file__).resolve().parent.parent / "bundled_nmap" / "nmap.exe"))
        for env_key in ("ProgramFiles(x86)", "ProgramFiles"):
            base = os.environ.get(env_key)
            if base:
                items.append(str(Path(base) / "Nmap" / "nmap.exe"))
        items.extend([r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe", "/usr/bin/nmap"])
        return items

    local = _local_candidates()
    for candidate in local:
        try:
            if candidate and Path(candidate).is_file():
                return str(Path(candidate).resolve())
        except OSError:
            continue
    # 仅当本地候选全部未命中时才扫描 PATH（放在最后，避免正常环境下的 40ms 无谓耗时）
    which = shutil.which("nmap")
    if which:
        return str(Path(which).resolve())
    return ""


def _read_reg_dword(path: str, name: str) -> int | None:
    if os.name != "nt":
        return None
    import winreg

    for hive_root in (winreg.HKEY_LOCAL_MACHINE,):
        try:
            with winreg.OpenKey(hive_root, path) as key:
                val, _ = winreg.QueryValueEx(key, name)
                return int(val)
        except OSError:
            continue
    return None


def _read_reg_str(path: str, name: str | None) -> str:
    if os.name != "nt":
        return ""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return str(val or "")
    except OSError:
        return ""


def get_npcap_info() -> dict:
    """Detect Npcap driver/service, AdminOnly policy and helper DLL availability."""
    admin_only: int | None = None
    install_dir = ""
    for reg_path in (r"SOFTWARE\WOW6432Node\Npcap", r"SOFTWARE\Npcap"):
        val = _read_reg_dword(reg_path, "AdminOnly")
        if val is not None:
            admin_only = val
        if not install_dir:
            install_dir = _read_reg_str(reg_path, None) or _read_reg_str(reg_path, "InstallDir")

    dll_candidates = [
        Path(r"C:\Windows\SysWOW64\Npcap\wpcap.dll"),
        Path(r"C:\Windows\System32\Npcap\wpcap.dll"),
        Path(r"C:\Windows\System32\wpcap.dll"),
    ]
    if install_dir:
        dll_candidates.append(Path(install_dir) / "wpcap.dll")
    dll_found = next((str(p) for p in dll_candidates if p.is_file()), "")

    _, sc_out, _ = run_capture(["sc.exe", "query", "npcap"], timeout=4)
    running = "RUNNING" in sc_out.upper()
    service_exists = ("STATE" in sc_out.upper()) or running

    version = ""
    npcap_sys = Path(r"C:\Program Files\Npcap\npcap.sys")
    if os.name == "nt" and npcap_sys.is_file():
        try:
            import struct

            ver_lib = ctypes.WinDLL("version")
            ver_lib.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint)]
            ver_lib.GetFileVersionInfoSizeW.restype = ctypes.c_uint
            ver_lib.GetFileVersionInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p]
            ver_lib.GetFileVersionInfoW.restype = ctypes.c_int
            ver_lib.VerQueryValueW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_uint)]
            ver_lib.VerQueryValueW.restype = ctypes.c_int

            handle_dummy = ctypes.c_uint(0)
            size = int(ver_lib.GetFileVersionInfoSizeW(str(npcap_sys), ctypes.byref(handle_dummy)) or 0)
            if size:
                buf = ctypes.create_string_buffer(size)
                if ver_lib.GetFileVersionInfoW(str(npcap_sys), 0, size, buf):
                    ptr = ctypes.c_void_p()
                    length = ctypes.c_uint(0)
                    if ver_lib.VerQueryValueW(buf, r"\VarFileInfo\Translation", ctypes.byref(ptr), ctypes.byref(length)) and ptr.value:
                        lang, cp = struct.unpack("<HH", ctypes.string_at(ptr.value, 4)[:4])
                        sub = f"\\StringFileInfo\\{lang:04x}{cp:04x}\\ProductVersion"
                        if ver_lib.VerQueryValueW(buf, sub, ctypes.byref(ptr), ctypes.byref(length)) and ptr.value:
                            version = ctypes.wstring_at(ptr.value).split("\x00")[0].strip()
        except Exception:
            version = ""

    return {
        "installed": bool(dll_found or install_dir or service_exists),
        "running": running,
        "service_exists": service_exists,
        "admin_only": admin_only,  # None 表示未知
        "dll_path": dll_found,
        "version": version,
        "install_dir": install_dir,
    }


def find_npcap_installer() -> str:
    """Locate an official Npcap installer bundled alongside NetScope."""
    import glob

    roots: list[Path] = []
    if getattr(sys, "frozen", False):
        roots.append(Path(sys.executable).resolve().parent / "drivers")
        roots.append(Path(sys.executable).resolve().parent / "_internal" / "drivers")
    roots.append(Path(__file__).resolve().parent.parent / "vendor_drivers")
    roots.append(Path.cwd() / "drivers")
    for root in roots:
        if root.is_dir():
            matches = sorted(root.glob("npcap*.exe"), key=lambda p: p.name, reverse=True)
            if matches:
                return str(matches[0].resolve())
    return ""


def sibling_tool(nmap_path: str, name: str) -> str:
    exe = name if os.name != "nt" or name.lower().endswith((".exe", ".bat")) else f"{name}.exe"
    if nmap_path:
        candidate = Path(nmap_path).resolve().parent / exe
        if candidate.is_file():
            return str(candidate)
    return shutil.which(name) or ""


def terminate_process_tree(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=8,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception:
            pass
    else:
        try:
            os.kill(pid, 9)
        except OSError:
            pass


def run_capture(args: list[str], timeout: float = 10.0, cwd: str | None = None) -> tuple[int, str, str]:
    """Run a program without a shell and return (exit_code, stdout, stderr)."""
    started = time.perf_counter()
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except OSError as exc:
        return 126, "", str(exc)
    try:
        out_b, err_b = proc.communicate(timeout=timeout)
        return int(proc.returncode or 0), decode_console(out_b), decode_console(err_b)
    except subprocess.TimeoutExpired:
        terminate_process_tree(proc.pid)
        try:
            out_b, err_b = proc.communicate(timeout=3)
        except Exception:
            out_b, err_b = b"", b""
        elapsed = time.perf_counter() - started
        return -9, decode_console(out_b), decode_console(err_b) + f"\n[NetScope] 执行超时 ({elapsed:.1f}s)，已终止进程。"


def normalize_mac(mac: str) -> str:
    raw = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(raw) != 12:
        return ""
    return ":".join(raw[i : i + 2].upper() for i in range(0, 12, 2))


def is_unicast_mac(mac: str) -> bool:
    norm = normalize_mac(mac)
    if not norm or norm == "00:00:00:00:00:00":
        return False
    first = int(norm[:2], 16)
    return (first & 1) == 0


def is_locally_administered_mac(mac: str) -> bool:
    norm = normalize_mac(mac)
    if not norm:
        return False
    # IEEE 802：首字节最低位为 I/G 位（单播为 0），次低位为 U/L 位（本地管理为 1）
    first = int(norm[:2], 16)
    return (first & 0x01) == 0 and (first & 0x02) != 0


def is_local_or_private_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or (addr.version == 4 and addr in CGNAT_NET)
    )


def is_valid_unicast_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (addr.is_multicast or addr.is_unspecified)


def parse_arp_output(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        match = re.search(
            r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f:-]{17})\s+(\S+)",
            line,
        )
        if not match:
            continue
        ip, raw_mac, kind = match.groups()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_multicast or addr.is_unspecified or ip.endswith(".255"):
            continue
        mac = normalize_mac(raw_mac)
        if not is_unicast_mac(mac):
            continue
        # 静态表项也保留，但过滤掉常见的组播映射已由 is_unicast_mac 完成。
        _ = kind
        result[ip] = mac
    return result


def parse_port_spec(spec: str, max_ports: int = 65535) -> list[int]:
    cleaned = (spec or "").strip()
    if cleaned in ("*", "-"):
        return list(range(1, 65536))
    tokens = [t for t in re.split(r"[,，;；\s]+", cleaned) if t]
    if not tokens:
        raise ValueError("端口列表为空，请输入如 22,80,443 或 1-1024。")
    ports: set[int] = set()
    for token in tokens:
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                raise ValueError(f"无法识别端口范围：{token}")
            start, end = int(parts[0]), int(parts[1])
        elif token.isdigit():
            start = end = int(token)
        else:
            raise ValueError(f"无法识别端口：{token}")
        if start < 1 or end > 65535 or start > end:
            raise ValueError(f"端口范围无效（须为 1-65535 且起点不大于终点）：{token}")
        if len(ports) + (end - start + 1) > max_ports:
            raise ValueError(f"端口数量超过上限 {max_ports}。")
        ports.update(range(start, end + 1))
    return sorted(ports)


def _ipv4_range(start: ipaddress.IPv4Address, end: ipaddress.IPv4Address) -> Iterable[str]:
    a, b = int(start), int(end)
    if b < a:
        raise ValueError(f"IP 范围起点大于终点：{start} - {end}")
    for num in range(a, b + 1):
        yield str(ipaddress.IPv4Address(num))


def parse_targets(text: str, max_hosts: int = 4096) -> list[str]:
    """Expand IPv4/CIDR/range/hostname tokens into unique targets, preserving order."""
    raw_tokens = [t for t in re.split(r"[\s,，;；]+", (text or "").strip()) if t]
    if not raw_tokens:
        raise ValueError("目标不能为空，请输入 IP、CIDR（如 192.168.1.0/24）或范围（如 192.168.1.10-50）。")

    result: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value in seen:
            return
        if len(result) >= max_hosts:
            raise ValueError(f"目标数量超过安全上限 {max_hosts} 个。请缩小网段范围，或分批扫描。")
        seen.add(value)
        result.append(value)

    for token in raw_tokens:
        # 常见简写 192.168.1.10-50
        short_range = re.fullmatch(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})", token)
        if short_range:
            prefix, s, e = short_range.groups()
            start, end = ipaddress.IPv4Address(f"{prefix}{s}"), ipaddress.IPv4Address(f"{prefix}{e}")
            for value in _ipv4_range(start, end):
                addr = ipaddress.ip_address(value)
                if not addr.is_multicast and not addr.is_unspecified and value not in (f"{prefix}255",):
                    add(value)
            continue

        if "/" in token:
            try:
                net = ipaddress.ip_network(token, strict=False)
            except ValueError as exc:
                raise ValueError(f"无效网段：{token}") from exc
            if net.version == 6:
                raise ValueError(f"图形网段展开暂不支持 IPv6 前缀 {token}；IPv6 地址请直接交给 Nmap 工作台并勾选 IPv6。")
            count = net.num_addresses if net.prefixlen >= 31 else net.num_addresses - 2
            if count > max_hosts:
                raise ValueError(f"网段 {token} 包含约 {count} 台主机，超过上限 {max_hosts}。请使用更小的子网。")
            for value in net.hosts():
                add(str(value))
            continue

        if "-" in token:
            left, right = token.split("-", 1)
            try:
                start, end = ipaddress.IPv4Address(left.strip()), ipaddress.IPv4Address(right.strip())
            except ValueError as exc:
                raise ValueError(f"无效 IP 范围：{token}") from exc
            est = int(end) - int(start) + 1
            if est > max_hosts:
                raise ValueError(f"IP 范围 {token} 过大（{est} 个），超过上限 {max_hosts}。")
            for value in _ipv4_range(start, end):
                addr = ipaddress.ip_address(value)
                if not addr.is_multicast and not addr.is_unspecified:
                    add(value)
            continue

        try:
            addr = ipaddress.ip_address(token)
            if addr.is_multicast or addr.is_unspecified:
                continue
            add(str(addr))
            continue
        except ValueError:
            pass

        if re.fullmatch(r"[A-Za-z0-9._-]+(?::\d+)?", token):
            host = token.split(":", 1)[0]
            add(host)
        else:
            raise ValueError(f"无法识别目标：{token}")
    return result


def ip_sort_key(value: str) -> str:
    """Uniform string sort key safe for Qt QVariant (IPv4 4:0000000001, IPv6 6:hex32)."""
    try:
        addr = ipaddress.ip_address(value)
        if addr.version == 4:
            return f"4:{int(addr):010d}"
        return f"6:{int(addr):032x}"
    except ValueError:
        return f"9:{value}"


def format_bytes(value: float) -> str:
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def format_rate(value: float) -> str:
    return f"{format_bytes(value)}/s"


def format_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def resolve_ipv4(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        return infos[0][4][0] if infos else host
    except OSError:
        return host


def split_extra_args(text: str) -> list[str]:
    if not text or not text.strip():
        return []
    lexer = shlex.shlex(text, posix=True)
    lexer.whitespace_split = True
    return list(lexer)


def open_path_in_explorer(path: str | Path) -> None:
    target = str(Path(path).resolve())
    if os.name == "nt":
        subprocess.Popen(["explorer.exe", target], creationflags=CREATE_NO_WINDOW)
    else:
        subprocess.Popen(["xdg-open", target])
