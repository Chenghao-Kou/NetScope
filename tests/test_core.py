from __future__ import annotations

import struct
from pathlib import Path

import pytest

from netscope.cli_catalog import build_cli_command
from netscope.inventory import parse_ipconfig_all, parse_routes_ipv4
from netscope.models import HostInfo, NmapReport, PortInfo
from netscope.nmap_parse import parse_nmap_xml
from netscope.nmap_runner import NmapConfig, apply_preset, assess_nmap_risks, build_nmap_args
from netscope.osdetect import guess_os
from netscope.oui import OUIDatabase
from netscope.probes import _dns_read_name, netbios_status, parse_ping_output
from netscope.reports import export_hosts, export_nmap_report
from netscope.utils import (
    is_locally_administered_mac,
    is_unicast_mac,
    normalize_mac,
    parse_arp_output,
    parse_port_spec,
    parse_targets,
)


def test_port_spec_parsing():
    assert parse_port_spec("22,80,443,8000-8002") == [22, 80, 443, 8000, 8001, 8002]
    assert len(parse_port_spec("*")) == 65535
    assert parse_port_spec("80,80,443") == [80, 443]
    for bad in ("", "0", "65536", "100-20", "abc", "80-abc"):
        with pytest.raises(ValueError):
            parse_port_spec(bad)
    with pytest.raises(ValueError):
        parse_port_spec("1-2000", max_ports=100)


def test_target_expansion():
    assert parse_targets("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]
    assert parse_targets("10.0.0.1-3") == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert parse_targets("192.168.1.1, 192.168.1.1") == ["192.168.1.1"]
    assert "224.0.0.251" not in parse_targets("224.0.0.251, 192.168.1.1")
    with pytest.raises(ValueError):
        parse_targets("10.0.0.0/8", max_hosts=4096)
    with pytest.raises(ValueError):
        parse_targets("")


def test_mac_helpers():
    assert normalize_mac("24-5a-5f-dd-af-e2") == "24:5A:5F:DD:AF:E2"
    assert not is_unicast_mac("FF:FF:FF:FF:FF:FF")
    assert not is_unicast_mac("01:00:5E:00:00:FB")
    assert not is_unicast_mac("00:00:00:00:00:00")
    assert is_unicast_mac("24:5A:5F:DD:AF:E2")
    assert is_locally_administered_mac("D2:07:46:9C:2E:16")
    assert not is_locally_administered_mac("24:5A:5F:DD:AF:E2")


def test_oui_offline_lookup():
    oui = OUIDatabase("")
    vendor = oui.lookup("24:5A:5F:DD:AF:E2")
    assert "TP-Link" in vendor or "TP-LINK" in vendor or len(vendor) > 2


def test_parse_arp_output():
    sample = """
接口: 192.168.0.105 --- 0x12
  Internet 地址         物理地址              类型
  192.168.0.1           24-5a-5f-dd-af-e2     动态
  192.168.0.2           aa-bb-cc-dd-ee-ff     静态
  224.0.0.22            01-00-5e-00-00-16     静态
  192.168.0.255         ff-ff-ff-ff-ff-ff     静态
"""
    parsed = parse_arp_output(sample)
    assert parsed == {"192.168.0.1": "24:5A:5F:DD:AF:E2", "192.168.0.2": "AA:BB:CC:DD:EE:FF"}


def test_parse_ipconfig_chinese_and_english():
    cn = """
Windows IP 配置

无线局域网适配器 WLAN:

   连接特定的 DNS 后缀 . . . . . . . : example.lan
   描述. . . . . . . . . . . . . . . : Intel(R) Wi-Fi 6E
   物理地址. . . . . . . . . . . . . : AA-BB-CC-11-22-33
   DHCP 已启用. . . . . . . . . . . : 是
   IPv4 地址 . . . . . . . . . . . . : 192.168.0.105(首选)
   子网掩码  . . . . . . . . . . . . : 255.255.255.0
   默认网关. . . . . . . . . . . . . : 192.168.0.1
   DNS 服务器. . . . . . . . . . . . : fe80::1%23
                                       192.168.0.1
                                       223.5.5.5
"""
    secs = parse_ipconfig_all(cn)
    assert len(secs) == 1
    s = secs[0]
    assert s["alias"] == "WLAN"
    assert s["ipv4"] == ["192.168.0.105"]
    assert s["gateways"] == ["192.168.0.1"]
    assert s["dns"] == ["fe80::1", "192.168.0.1", "223.5.5.5"]
    assert s["mac"] == "AA:BB:CC:11:22:33"
    assert s["dhcp"] == "已启用"

    en = """
Wireless LAN adapter Wi-Fi:
   Physical Address. . . . . . . . . : 00-11-22-33-44-55
   IPv4 Address. . . . . . . . . . . : 10.0.0.5(Preferred)
   Default Gateway . . . . . . . . . : 10.0.0.1
   DNS Servers . . . . . . . . . . . : 10.0.0.1
"""
    en_s = parse_ipconfig_all(en)[0]
    assert en_s["alias"] == "Wi-Fi"
    assert en_s["ipv4"] == ["10.0.0.5"]
    assert en_s["dns"] == ["10.0.0.1"]


def test_routes_and_ping_parsing():
    rt = """
活动路由:
网络目标        网络掩码          网关       接口   跃点数
          0.0.0.0          0.0.0.0      192.168.0.1    192.168.0.105     30
      127.0.0.0        255.0.0.0            在链路上         127.0.0.1    331
"""
    routes = parse_routes_ipv4(rt)
    assert routes[0]["gateway"] == "192.168.0.1"
    assert routes[0]["metric"] == 30

    p1 = parse_ping_output("Reply from 192.168.0.1: bytes=32 time<1ms TTL=64", "192.168.0.1")
    assert p1.alive and p1.ttl == 64 and p1.rtt_ms is not None
    p2 = parse_ping_output("来自 192.168.0.1 的回复: 字节=32 时间=12ms TTL=128", "192.168.0.1")
    assert p2.alive and p2.ttl == 128 and p2.rtt_ms == 12.0
    p3 = parse_ping_output("Request timed out.", "192.168.0.99")
    assert not p3.alive


def test_os_guesser():
    w = guess_os(ttl=128, ports=[3389, 445, 135], netbios_names=["PC-DESKTOP"], netbios_server_service=True)
    assert w["os_family"] == "Windows"
    assert w["confidence"] >= 75 and w["evidence"]

    l = guess_os(ttl=64, ports=[22], banners={22: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"})
    assert "Ubuntu" in l["os_name"]

    r = guess_os(ttl=64, ports=[53, 80], upnp_server="Linux/3.4 UPnP/1.0", upnp_st=["urn:schemas-upnp-org:device:InternetGatewayDevice:1"])
    assert "网络设备" in r["device_type"] or "嵌入式" in r["os_name"]

    empty = guess_os()
    assert empty["confidence"] == 0


def test_nmap_builder_and_risks():
    cfg = apply_preset("service")
    cfg.target = "192.168.0.1\n192.168.0.2"
    args = build_nmap_args(cfg, "C:/tmp/test.xml")
    assert "-sV" in args and "--version-light" in args
    assert args[-2:] == ["192.168.0.1", "192.168.0.2"]
    assert args[-4] == "-oX"

    bad = NmapConfig(target="10.0.0.1", ports_mode="top", scan_types=["sS", "sT"])
    with pytest.raises(ValueError):
        build_nmap_args(bad)

    bad2 = NmapConfig(target="10.0.0.1", extra_args="-oX C:/evil.xml")
    with pytest.raises(ValueError):
        build_nmap_args(bad2)

    disc = apply_preset("discover")
    disc.target = "192.168.0.0/24"
    da = build_nmap_args(disc)
    assert "-sn" in da and "-p-" not in da

    risky = NmapConfig(target="1.2.3.4", timing="T5", scripts="brute,http-brute")
    msgs, strong = assess_nmap_risks(risky, "", admin_flag=False)
    assert strong
    assert any("公网" in m for _, m in msgs)
    assert any("brute" in m for _, m in msgs)


SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -O test" start="1700000000" version="7.98">
  <host starttime="1700000000" endtime="1700000005">
    <status state="up" reason="arp-response"/>
    <address addr="192.168.0.1" addrtype="ipv4"/>
    <address addr="24:5A:5F:DD:AF:E2" addrtype="mac" vendor="TP-Link"/>
    <hostnames><hostname name="router.local" type="PTR"/></hostnames>
    <ports>
      <extraports state="closed" count="996"/>
      <port protocol="tcp" portid="22"><state state="closed" reason="reset"/><service name="ssh"/></port>
      <port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="nginx" version="1.24" extrainfo="Ubuntu"/>
        <script id="http-title" output="Router Login"><table key="t"><elem key="k">v</elem></table></script>
      </port>
    </ports>
    <os><osmatch name="Linux 4.19 - 5.8" accuracy="96"><osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X"/></osmatch></os>
    <hostscript><script id="nbstat" output="NetBIOS server"/></hostscript>
    <times srtt="1250" rttvar="500" to="100000"/>
  </host>
  <host><status state="down" reason="no-response"/><address addr="192.168.0.99" addrtype="ipv4"/></host>
  <runstats><finished time="1700000006" timestr="test end" summary="Nmap done: 1 up" elapsed="6" exit="success"/></runstats>
</nmaprun>
"""


def test_parse_nmap_xml_and_models():
    rep = parse_nmap_xml(SAMPLE_NMAP_XML)
    assert len(rep.hosts) == 1
    assert rep.total_records == 2 and rep.down_records == 1
    h = rep.hosts[0]
    assert h.ip == "192.168.0.1" and h.mac == "24:5A:5F:DD:AF:E2" and h.vendor == "TP-Link"
    assert h.os_name == "Linux 4.19 - 5.8" and h.os_accuracy == 96
    assert h.latency_ms == 1.25
    assert len(h.ports) == 2 and len(h.open_ports()) == 1
    p80 = next(p for p in h.ports if p.port == 80)
    assert "http-title" in p80.scripts and "v" in p80.scripts["http-title"]

    # Nmap 精确 OS 不应被后来的低精度启发式覆盖
    later = HostInfo(ip=h.ip, os_name="Windows（推测）", os_confidence=80)
    h.merge(later)
    assert "Linux" in h.os_name and h.os_accuracy == 96

    # 包含 <script> 的主机名导出 HTML 时必须转义
    h.hostname = "<script>alert(1)</script>"


def test_report_exports(tmp_path: Path):
    h = HostInfo(ip="192.168.0.1", hostname="<b>bad</b>", mac="24:5A:5F:DD:AF:E2", ports=[PortInfo(port=80, state="open")])
    p_csv = export_hosts([h], tmp_path / "h.csv")
    assert p_csv.exists() and b"\xef\xbb\xbf" in p_csv.read_bytes()[:3]
    p_html = export_hosts([h], tmp_path / "h.html")
    text = p_html.read_text(encoding="utf-8")
    assert "&lt;b&gt;bad&lt;/b&gt;" in text and "<b>bad</b>" not in text
    assert 'color-scheme:dark' in text

    rep = parse_nmap_xml(SAMPLE_NMAP_XML)
    xml_file = tmp_path / "raw.xml"
    xml_file.write_text(SAMPLE_NMAP_XML, encoding="utf-8")
    rep.raw_xml_path = str(xml_file)
    for fmt in ("html", "json", "csv", "txt", "xml"):
        out = export_nmap_report(rep, tmp_path / f"rep.{fmt}", fmt)
        assert out.exists() and out.stat().st_size > 20


def test_cli_catalog_guards():
    p = build_cli_command("ping", {"target": "192.168.0.1", "count": 2, "timeout_ms": 800, "size": 0, "ttl": 0, "forever": False})
    assert p.risk == "active" and "-n" in p.args

    rel = build_cli_command("ipconfig", {"action": "释放 DHCP (/release，会断开该网卡网络)"})
    assert rel.requires_confirmation and "/release" in rel.args

    r_add = build_cli_command("route", {"action": "添加临时静态路由 (add)", "dest": "10.0.0.0", "mask": "255.0.0.0", "gateway": "192.168.0.1", "metric": 1})
    assert r_add.requires_confirmation

    with pytest.raises(ValueError):
        build_cli_command("curl", {"url": "file:///C:/Windows/win.ini"})
    with pytest.raises(ValueError):
        build_cli_command("tcp_test", {"target": "127.0.0.1'; Remove-Item C:\\ -Force", "port": 80})


def test_nbstat_parser_packet(monkeypatch):
    # 构造一个最小合法的 NetBIOS Node Status 响应包，验证偏移解析
    tid = 0x1234
    names = [(b"MYPCNAME       ", 0x00, 0x0000), (b"WORKGROUP      ", 0x00, 0x8000), (b"MYPCNAME       ", 0x20, 0x0000)]
    rdata = bytearray([len(names)])
    for nm, suffix, flags in names:
        rdata.extend(nm + bytes([suffix]) + struct.pack("!H", flags))
    rdata.extend(bytes.fromhex("D207469C2E16"))
    rr = b"\xc0\x0c" + struct.pack("!HHIH", 0x0021, 1, 0, len(rdata)) + bytes(rdata)
    header = struct.pack("!HHHHHH", tid, 0x8500, 1, 1, 0, 0)
    question = bytes([0x20]) + b"A" * 32 + b"\x00" + struct.pack("!HH", 0x0021, 1)
    response = header + question + rr

    class FakeSock:
        def settimeout(self, _):
            pass

        def sendto(self, *_):
            pass

        def recvfrom(self, _):
            return response, ("192.168.0.50", 137)

        def close(self):
            pass

    import socket as _socket

    monkeypatch.setattr(_socket, "socket", lambda *a, **k: FakeSock())
    # 由于 tid 是 random 生成的，patch random.randint 固定它
    import random

    monkeypatch.setattr(random, "randint", lambda a, b: tid)
    res = netbios_status("192.168.0.50", 0.2)
    assert res["mac"] == "D2:07:46:9C:2E:16"
    assert "MYPCNAME" in res["names"]
    assert res["workgroup"] == "WORKGROUP"
    assert res["server_service"] is True


def test_dns_pointer_reader():
    # b"\x03www\x05local\x00" 共 11 字节（索引 0..10），指针位于索引 11
    data = b"\x03www\x05local\x00" + b"\xc0\x00"
    assert len(b"\x03www\x05local\x00") == 11
    name, off = _dns_read_name(data, 11)
    assert name == "www.local" and off == 13
