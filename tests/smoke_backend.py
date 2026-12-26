from __future__ import annotations

import tempfile
import time
from pathlib import Path

from netscope.discovery import DiscoveryOptions, discover_network
from netscope.inventory import SystemInventory
from netscope.nmap_parse import parse_nmap_xml
from netscope.nmap_runner import apply_preset, build_nmap_args
from netscope.oui import OUIDatabase
from netscope.utils import find_nmap, find_npcap_installer, get_npcap_info, parse_port_spec, parse_targets, run_capture


def main() -> None:
    nmap = find_nmap()
    print("nmap:", nmap)
    print("npcap:", get_npcap_info())
    print("installer:", find_npcap_installer())

    inv = SystemInventory()
    ifs = inv.get_interfaces()
    print("interfaces:", len(ifs), [(i.name, i.ipv4, i.gateway, i.dns) for i in ifs[:4]])
    print("subnets:", [(s["cidr"], s["interface"], s["default"], s["is_virtual"]) for s in inv.local_subnets()])
    conns = inv.get_connections()
    summary = inv.connection_summary(conns)
    print("conn summary:", {k: v for k, v in summary.items() if k != "top_processes"})
    print("top procs:", summary["top_processes"][:3])
    print("targets:", parse_targets("192.168.0.1, 192.168.0.2-4")[:10])
    print("ports:", parse_port_spec("22,80,443,8000-8003"))

    cfg = apply_preset("lan_profile")
    cfg.target = "192.168.0.1"
    args = build_nmap_args(cfg, "test.xml")
    print("nmap args sample:", args[:18], "...", args[-3:])

    t0 = time.time()
    res = discover_network(
        ["192.168.0.1", "192.168.0.105"],
        DiscoveryOptions(mode="fast", port_mode="top32", nmap_path=nmap, local_ip="192.168.0.105"),
        oui=OUIDatabase(nmap),
    )
    print("discovery took", round(time.time() - t0, 2), "notes:", res.notes)
    for h in res.hosts:
        print(" HOST:", h.ip, h.mac, h.vendor, "ttl=", h.ttl, "os=", h.os_name, h.os_confidence, "open=", h.open_port_numbers(), "hostname=", h.hostname)

    # 对网关 3 个端口做一次真实 Nmap 服务识别并验证 XML 解析
    tmp_dir = Path(tempfile.mkdtemp(prefix="netscope_smoke_"))
    xml_path = tmp_dir / "nmap.xml"
    nmap_args = [nmap, "-sV", "--version-light", "-p", "80,443,22", "-n", "-T4", "--host-timeout", "8s", "-oX", str(xml_path), "192.168.0.1"]
    code, out, err = run_capture(nmap_args, timeout=30)
    print("nmap real scan exit:", code, "xml exists:", xml_path.exists())
    if xml_path.exists():
        rep = parse_nmap_xml(xml_path)
        print("nmap parsed hosts:", len(rep.hosts), "summary:", rep.summary)
        for h in rep.hosts:
            print(" NMAP HOST:", h.ip, h.mac, h.vendor, h.os_name, [(p.port, p.state, p.service, p.version_text[:50]) for p in h.ports])
        # 测试结束后把整个临时目录交给 trash.py 移入回收站
        import subprocess
        import sys

        subprocess.run([sys.executable, r"C:\Users\User\.workbuddy\scripts\trash.py", str(tmp_dir)], env={"PYTHONIOENCODING": "utf-8", **__import__("os").environ}, check=False)
    else:
        print("nmap stderr:", err[-500:], out[-500:])


if __name__ == "__main__":
    main()
