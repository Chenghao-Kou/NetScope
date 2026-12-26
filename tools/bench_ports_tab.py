"""定位 _load_ports_tab(only_open=False) 在 6.5 万内存 port_states 下的耗时点。"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from netscope.ports import SERVICE_DB
from tests.test_perf_guard import _make_bloated_assets_dict

t0 = time.perf_counter()
for p in range(1, 65536):
    SERVICE_DB.service_name(p)
print(f"SERVICE_DB full sweep: {(time.perf_counter()-t0)*1000:.1f} ms")
print("nmap-services loaded entries:", len(SERVICE_DB._map), "loaded:", SERVICE_DB._loaded)

app = QApplication.instance() or QApplication(sys.argv[:1])
from netscope.intel import IntelEngine
from netscope.ui.pages.device_analysis import DeviceAnalysisPage
from netscope.ui.state import AppContext

import tempfile
tmp = Path(tempfile.mkdtemp(prefix="ns_bench_pt_"))
ctx = AppContext()
ctx.startup_auto_collect = False
ctx.auto_intel_enabled = False
ctx.intel._dirty_assets = False
ctx.intel._dirty_findings = False
ctx.intel = IntelEngine(oui=ctx.oui, inventory=ctx.inventory, storage_dir=tmp)

ip = "192.168.0.102"
bloated = _make_bloated_assets_dict(ip)
ctx.intel.records[ip] = bloated["records"][ip]

page = DeviceAnalysisPage(ctx)
page.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
page.port_only_open_cb.setChecked(True)
page.focus_device(ip)
app.processEvents()
print("focus_device done, rows:", page.port_table.rowCount())

full = ctx.intel.get_host_full(ip)
t0 = time.perf_counter()
page._load_ports_tab(full)
print(f"_load_ports_tab(only_open=True) direct: {(time.perf_counter()-t0)*1000:.1f} ms, rows={page.port_table.rowCount()}")

page.port_only_open_cb.setChecked(False)
t0 = time.perf_counter()
page._load_ports_tab(full)
app.processEvents()
print(f"setChecked(False)+_load_ports_tab: {(time.perf_counter()-t0)*1000:.1f} ms, rows={page.port_table.rowCount()}")

# 只测表格 set_rows 耗时
rows = [[i, "TCP", "closed", "svc", "—", "—", "（端口状态追踪记录）", "状态追踪"] for i in range(65531)]
t0 = time.perf_counter()
page.port_table.set_rows(rows, preserve_selection_col=0)
app.processEvents()
print(f"DataTable.set_rows(65531 rows) alone: {(time.perf_counter()-t0)*1000:.1f} ms")
ctx.intel._dirty_assets = False
