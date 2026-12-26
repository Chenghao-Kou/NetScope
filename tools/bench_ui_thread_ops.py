"""量化剩余主线程操作的耗时，作为“是否必须后台化”的决策依据（只读，不修改用户数据）。"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def timed(label, fn):
    t0 = time.perf_counter()
    r = fn()
    ms = (time.perf_counter() - t0) * 1000
    print(f"{label:52s}: {ms:8.1f} ms")
    return r


from netscope.cli_catalog import check_cli_availability
from netscope.config import load_settings, save_settings
from netscope.intel import IntelEngine
from netscope.nmap_runner import list_scan_history, load_nse_catalog
from netscope.oui import OUIDatabase
from netscope.utils import find_nmap, find_npcap_installer
from netscope.vuln_scan import get_nuclei_templates_status

nmap = find_nmap("")
timed("find_nmap", lambda: nmap)
timed("find_npcap_installer", find_npcap_installer)
timed("check_cli_availability", lambda: check_cli_availability(nmap))
timed("load_nse_catalog", lambda: load_nse_catalog(nmap))
timed("get_nuclei_templates_status (rglob 14633 yaml)", get_nuclei_templates_status)
s = timed("load_settings", load_settings)
timed("save_settings", lambda: save_settings(s))
timed("OUIDatabase.db load", lambda: len(OUIDatabase(nmap).db))
timed("list_scan_history", list_scan_history)

from netscope.ui.state import AppContext

ctx = AppContext()
timed("ctx.save_settings (含 oui.reload)", ctx.save_settings)
timed("intel.analysis_summary", ctx.intel.analysis_summary)
timed("intel.list_devices", ctx.intel.list_devices)
timed("intel.list_findings(all)", lambda: ctx.intel.list_findings(status="all"))
timed("intel.flush (一致性写盘)", ctx.intel.flush)


def export_global():
    from netscope.intel_reports import export_global_intel_report

    summary = ctx.intel.analysis_summary()
    devices = ctx.intel.list_devices()
    findings = ctx.intel.list_findings(status="all")
    sources = ctx.intel.source_file_list()
    p = Path(tempfile.gettempdir()) / "ns_bench_report.html"
    t0 = time.perf_counter()
    export_global_intel_report(summary, devices, findings, sources, str(p), "html")
    ms = (time.perf_counter() - t0) * 1000
    size = p.stat().st_size
    try:
        p.unlink()
    except OSError:
        pass
    return ms, size


res = timed("export_global_intel_report(html) 生成+写盘", export_global)
print(f"  -> export ms={res[0]:.1f}, bytes={res[1]}")

# 各页面构造耗时（MainWindow 启动时同步构造全部 10 页）
from PySide6.QtWidgets import QApplication

app = QApplication.instance() or QApplication(sys.argv[:1])
from netscope.ui.pages.connections import ConnectionsPage
from netscope.ui.pages.dashboard import DashboardPage
from netscope.ui.pages.device_analysis import DeviceAnalysisPage
from netscope.ui.pages.hosts import HostsPage
from netscope.ui.pages.intel_summary import IntelSummaryPage
from netscope.ui.pages.nmap_page import NmapPage
from netscope.ui.pages.portscan import PortScanPage
from netscope.ui.pages.settings import SettingsPage
from netscope.ui.pages.vuln_scan import VulnScanPage
from netscope.ui.pages.cli_tools import CliToolsPage

total = 0.0
for name, cls in [
    ("dashboard", DashboardPage),
    ("intel", IntelSummaryPage),
    ("hosts", HostsPage),
    ("device", DeviceAnalysisPage),
    ("connections", ConnectionsPage),
    ("ports", PortScanPage),
    ("vuln", VulnScanPage),
    ("nmap", NmapPage),
    ("cli", CliToolsPage),
    ("settings", SettingsPage),
]:
    t0 = time.perf_counter()
    page = cls(ctx)
    ms = (time.perf_counter() - t0) * 1000
    total += ms
    print(f"页面构造 {name:14s}: {ms:8.1f} ms")
    page.deleteLater()
print(f"{'全部 10 页构造合计':40s}: {total:8.1f} ms")
ctx.shutdown_all()
