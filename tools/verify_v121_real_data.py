r"""v1.2.1 真机验收：用备份的 7MB 旧版膨胀数据验证加载自动瘦身 + 设备分析台刷新耗时。

用法：.venv/Scripts/python.exe tools/verify_v121_real_data.py
说明：使用临时目录副本测试，不改动 %APPDATA%\NetScope 下的真实运行数据。
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from netscope.intel import IntelEngine
from netscope.ui.pages.device_analysis import DeviceAnalysisPage
from netscope.ui.state import AppContext
from netscope.ui.theme import apply_app_style


def main() -> int:
    backups = sorted((ROOT / "backups").glob("intel_assets_pre_v121_*.json"))
    if not backups:
        print("未找到备份文件 backups/intel_assets_pre_v121_*.json")
        return 1
    src = backups[-1]
    tmp = Path(tempfile.mkdtemp(prefix="ns_v121_verify_"))
    (tmp / "intel_assets.json").write_bytes(src.read_bytes())
    before_size = (tmp / "intel_assets.json").stat().st_size
    print(f"source backup: {src.name}, size={before_size/1024/1024:.2f} MB")

    t0 = time.perf_counter()
    eng = IntelEngine(storage_dir=tmp)
    load_ms = (time.perf_counter() - t0) * 1000
    rec = eng.records.get("192.168.0.102", {})
    pst = rec.get("port_states", {})
    open_ports = eng.get_host_full("192.168.0.102").get("current_open_ports", [])
    print(f"load+build ms: {load_ms:.1f}")
    print(f"192.168.0.102 port_states after migration: {len(pst)} (was 65535)")
    print(f"192.168.0.102 open ports preserved: {open_ports}")
    assert len(pst) <= 500, "port_states 未瘦身"
    assert set(open_ports) == {35271, 45061, 46445, 62110}, f"开放端口丢失：{open_ports}"

    eng.flush()
    after_size = (tmp / "intel_assets.json").stat().st_size
    print(f"after flush size: {after_size/1024:.1f} KB (from {before_size/1024/1024:.2f} MB, ratio {after_size/before_size*100:.2f}%)")

    app = QApplication.instance() or QApplication(sys.argv[:1])
    apply_app_style(app)
    ctx = AppContext()
    ctx.startup_auto_collect = False
    ctx.auto_intel_enabled = False
    ctx.intel._dirty_assets = False
    ctx.intel._dirty_findings = False
    # 重新从瘦身后的临时文件构建，再放到会话上下文里
    ctx.intel = IntelEngine(oui=ctx.oui, inventory=ctx.inventory, storage_dir=tmp)
    page = DeviceAnalysisPage(ctx)
    page.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
    page.port_only_open_cb.setChecked(True)
    t1 = time.perf_counter()
    page.focus_device("192.168.0.102")
    app.processEvents()
    focus_ms = (time.perf_counter() - t1) * 1000
    print(f"DeviceAnalysisPage.focus_device('192.168.0.102') ms: {focus_ms:.1f}, port rows: {page.port_table.rowCount()}")
    assert focus_ms < 1500, f"设备分析台刷新仍过慢：{focus_ms:.1f}ms"
    assert page.port_table.rowCount() == len(open_ports)
    QApplication.processEvents()
    print("VERIFY_V121_REAL_DATA_OK")
    shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
