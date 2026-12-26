from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from netscope.intel import IntelEngine
from netscope.models import Finding, HostInfo, PortInfo, compute_canonical
from netscope.nmap_parse import _unescape_nmap_hex
from netscope.openvas_client import parse_gvm_report_xml
from netscope.vuln_native import _mysql_version_from_banner
from netscope.vuln_scan import build_fscan_args, import_vulnerability_file, parse_fscan_report

ROOT = Path(__file__).resolve().parents[1]


def test_cross_tool_canonical_and_merge():
    nmap_f = Finding(host="192.168.1.10", port=445, title="MS17-010", cve_ids=["CVE-2017-0143"], tools=["Nmap NSE"], severity="high")
    nuc_f = Finding(host="192.168.1.10", port=445, title="MS17-010 EternalBlue", cve_ids=["CVE-2017-0143"], tools=["Nuclei"], severity="critical", cvss=9.8)
    assert nmap_f.uid == nuc_f.uid
    nmap_f.upsert_from(nuc_f)
    assert nmap_f.cross_validated and set(nmap_f.tools) == {"Nmap NSE", "Nuclei"}
    assert nmap_f.severity == "critical" and nmap_f.cvss == 9.8

    # 未授权 Redis：原生审计与 Nuclei 标题映射到同一 canonical
    c1 = compute_canonical("原生基线/TLS 审计", "", "Redis 未授权访问（无需认证即可执行命令）")
    c2 = compute_canonical("Nuclei", "redis-unauthorized-access", "Redis Unauthorized Access")
    assert c1 == c2 == "exposure:redis-unauth"


def test_nmap_hex_unescape():
    s = "TL-7DR3610\\xE6\\x98\\x93\\xE5\\xB1\\x95\\xE7\\x89\\x88"
    assert _unescape_nmap_hex(s) == "TL-7DR3610易展版"


def test_fscan_security_wrapper_and_parser(tmp_path: Path):
    exe = str(ROOT / "vendor_tools" / "fscan" / "fscan.exe")
    args = build_fscan_args(exe, "192.168.1.1", "80,443", str(tmp_path / "out.json"), profile="safe_poc")
    assert "-nobr" in args and "-noredis" in args and "-nopoc" not in args
    s_args = build_fscan_args(exe, "192.168.1.1", "80", str(tmp_path / "out.json"), profile="service_only")
    assert "-nopoc" in s_args

    for bad_extra in ("-rf id_rsa.pub", "-rsh 1.2.3.4:4444", "-local cleaner", "-user admin -pwd 123456", "-nobr=false", "-pwdf pass.txt"):
        with pytest.raises(ValueError):
            build_fscan_args(exe, "192.168.1.1", "80", str(tmp_path / "out.json"), extra_args=bad_extra)

    sample = ROOT / "tests" / "fscan_sample_ports.json"
    findings, hosts, summary = parse_fscan_report(sample)
    assert len(findings) == 0 and len(hosts) == 1
    h = hosts[0]
    assert h.ip == "192.168.0.1"
    assert len(h.ports) == 1 and h.ports[0].port == 80 and h.ports[0].protocol == "tcp"
    assert h.ports[0].service == "http" and h.ports[0].source == "fscan"

    # 合成 fscan 漏洞条目验证 details 字段解析
    data = {
        "summary": {"total_vulns": 1},
        "vulns": [
            {
                "target": "http://192.168.1.20:8080/login",
                "status": "vulnerable",
                "details": {
                    "vulnerability_type": "poc-yaml-example-cve-2024-12345",
                    "vulnerability_name": "示例远程命令执行漏洞",
                    "description": "RCE 命令执行测试说明",
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-12345"],
                    "parameters": {"cmd": "echo test"},
                },
            }
        ],
    }
    fp = tmp_path / "fscan_vuln.json"
    fp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    fs, _hs, _ = parse_fscan_report(fp)
    assert len(fs) == 1
    f = fs[0]
    assert f.host == "192.168.1.20" and f.port == 8080 and f.severity == "high"
    assert "CVE-2024-12345" in f.cve_ids and f.title == "示例远程命令执行漏洞"


GVM_XML = """<?xml version="1.0" encoding="UTF-8"?>
<get_report_response status="200" status_text="OK">
  <report id="rep-1">
    <results>
      <result id="r1">
        <name>OpenSSH 严重 RCE 漏洞</name>
        <severity>9.8</severity>
        <threat>High</threat>
        <host><ip>192.168.1.30</ip><hostname>srv1</hostname></host>
        <port>22/tcp</port>
        <description>远程命令执行缺陷</description>
        <solution>升级到 9.8p1</solution>
        <nvt><oid>1.3.6.1.4.1.25623.1.0.999</oid><name>OpenSSH RCE</name>
          <refs><ref type="cve" id="CVE-2024-6387"/></refs>
        </nvt>
      </result>
      <result id="r2">
        <name>误报标记项</name><severity>7.5</severity><threat>False Positive</threat>
        <host><ip>192.168.1.30</ip></host><port>80/tcp</port>
      </result>
    </results>
  </report>
</get_report_response>
"""


def test_openvas_xml_parsing_and_false_positive_filter(tmp_path: Path):
    findings, meta = parse_gvm_report_xml(GVM_XML)
    assert len(findings) == 1 and meta["skipped_false_positive"] == 1
    f = findings[0]
    assert f.host == "192.168.1.30" and f.port == 22 and f.protocol == "tcp"
    assert f.severity == "high" and f.cvss == 9.8 and "升级到 9.8p1" in f.remediation
    assert "CVE-2024-6387" in f.cve_ids and f.canonical == "cve:CVE-2024-6387"

    fp = tmp_path / "openvas.xml"
    fp.write_text(GVM_XML, encoding="utf-8")
    fs, hs, label = import_vulnerability_file(fp)
    assert len(fs) == 1 and len(hs) == 1 and "OpenVAS" in label


def test_mysql_banner_parse():
    ver = b"8.0.36"
    payload = bytes([10]) + ver + b"\x00" + b"\x12\x34\x56\x78"
    pkt = len(payload).to_bytes(3, "little") + b"\x00" + payload
    assert _mysql_version_from_banner(pkt) == "8.0.36"


def test_intel_engine_dedup_status_snapshot_and_persistence(tmp_path: Path):
    eng = IntelEngine(storage_dir=tmp_path)
    h1 = HostInfo(ip="192.168.50.10", mac="24:5A:5F:DD:AF:E2", vendor="TP-Link", os_name="Windows", os_confidence=70, status="up")
    h1.upsert_port(PortInfo(port=80, state="open", service="http", source="connect"))
    h1.upsert_port(PortInfo(port=3389, state="open", service="rdp", source="connect"))
    eng.ingest_hosts([h1], label="第一轮扫描", snapshot=True)
    eng.record_manual_snapshot("192.168.50.10", "基准快照1")

    # 第二轮测了 80 和 3389，80 仍开，3389 已关闭
    h2 = HostInfo(ip="192.168.50.10", mac="24:5A:5F:DD:AF:E2", status="up")
    h2.upsert_port(PortInfo(port=80, state="open", service="http"))
    eng.ingest_hosts([h2], label="第二轮端口扫描", snapshot=True, tested_ports_map={"192.168.50.10": {80, 3389}})
    assert 3389 not in eng.get_host_full("192.168.50.10")["current_open_ports"]
    diff = "\n".join(eng.compare_ip_snapshots("192.168.50.10"))
    assert "3389" in diff

    # MAC 变化写入时间线
    h3 = HostInfo(ip="192.168.50.10", mac="AA:BB:CC:11:22:33", status="up")
    eng.ingest_hosts([h3], label="第三轮", snapshot=True)
    full = eng.get_host_full("192.168.50.10")
    assert any("MAC 地址变化" in ev["text"] for ev in full["timeline"])

    # 自定义备注持久化
    eng.update_host_note("192.168.50.10", "客厅 NAS", "放在电视柜旁边")

    # 风险：ignored 保持忽略，resolved 复现自动重开
    f_ignore = Finding(host="192.168.50.10", port=80, title="低风险测试项A", severity="low", canonical="rule:test-a", tools=["Nuclei"])
    f_res = Finding(host="192.168.50.10", port=445, title="严重测试项B", severity="high", canonical="rule:test-b", tools=["Nmap NSE"])
    eng.ingest_findings([f_ignore, f_res])
    eng.set_finding_status(f_ignore.uid, "ignored")
    eng.set_finding_status(f_res.uid, "resolved")
    eng.ingest_findings([f_ignore, f_res])  # 再次扫到
    open_list = eng.list_findings(status="open")
    ignored_list = eng.list_findings(status="ignored")
    assert len(ignored_list) == 1 and ignored_list[0].title == "低风险测试项A"
    assert len(open_list) == 1 and open_list[0].title == "严重测试项B"

    # 跨工具合并到同一个 uid（不同 canonical 但通过 CVE 合并的例子）
    g1 = Finding(host="192.168.50.10", port=443, title="SSL vuln", cve_ids=["CVE-2023-1111"], tools=["Nmap NSE"])
    g2 = Finding(host="192.168.50.10", port=443, title="SSL vuln", cve_ids=["CVE-2023-1111"], tools=["Nuclei"])
    eng.ingest_findings([g1])
    eng.ingest_findings([g2])
    cross = [x for x in eng.list_findings(status="all") if x.cross_validated]
    assert any(x.host == "192.168.50.10" and set(x.tools) == {"Nmap NSE", "Nuclei"} for x in cross)

    # 新建实例验证落盘重载
    eng.flush()
    eng2 = IntelEngine(storage_dir=tmp_path)
    rec2 = eng2.get_host_full("192.168.50.10")
    assert rec2["custom_name"] == "客厅 NAS" and rec2["note"] == "放在电视柜旁边"
    s = eng2.analysis_summary()
    assert s["devices_total"] >= 1 and s["insights"]


def test_intel_import_reports_incremental(tmp_path: Path, monkeypatch):
    hist = tmp_path / "history"
    hist.mkdir()
    monkeypatch.setattr("netscope.intel.HISTORY_DIR", hist)
    nmap_xml = hist / "scan_test1.xml"
    nmap_xml.write_text(
        """<?xml version="1.0"?><nmaprun version="7.98"><host><status state="up"/><address addr="192.168.60.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host><runstats><finished/></runstats></nmaprun>""",
        encoding="utf-8",
    )
    eng = IntelEngine(storage_dir=tmp_path / "store")
    r1 = eng.ingest_existing_reports(force=False)
    assert r1["imported_files"] == 1 and eng.get_host_info("192.168.60.1") is not None
    r2 = eng.ingest_existing_reports(force=False)
    assert r2["imported_files"] == 0 and r2["skipped_files"] == 1


def test_certificate_der_parser_offline():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    from netscope.http_probe import parse_certificate_info

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-netscope.local"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NetScope Lab")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=100))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    info = parse_certificate_info(der)
    assert info["subject_cn"] == "test-netscope.local"
    assert info["subject_o"] == "NetScope Lab"
    assert info["issuer_cn"] == "test-netscope.local"
    assert 98 <= info["days_left"] <= 100
