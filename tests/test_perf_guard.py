"""性能护栏与卡死回归测试（针对 v1.2.0 全端口扫描后设备分析台假死事故的防复发测试）。

事故根因回顾：
1) 全端口扫描把 65,531 个 closed 端口永久写入 port_states（单记录 4.7MB）；
2) 设备分析台 _load_ports_tab 在主线程遍历这 6.5 万个端口调用 SERVICE_DB.service_name()；
3) service_name() 未命中时调用 socket.getservbyport()（Windows 底层 WSALookupServiceNext + ReadFile，平均 2.47ms/次），
   单次刷新在 UI 线程阻塞约 162 秒，导致窗口无响应后自行恢复。

本测试确保以上三个环节都不会复发。所有测试均使用 tmp_path 隔离存储，不触碰真实用户情报库。
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from netscope.intel import MAX_CLOSED_PORT_STATES, IntelEngine
from netscope.models import HostInfo, PortInfo
from netscope.ports import SERVICE_DB


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication(sys.argv[:1])
    return app


def _make_bloated_assets_dict(ip: str = "192.168.0.102") -> dict:
    """构造与事故现场一致的旧版膨胀数据：4 个开放端口 + 65,531 个 closed 端口状态。"""

    h = HostInfo(ip=ip, mac="FC:94:35:A3:BC:FE", vendor="Huawei Technologies", status="up")
    open_nums = [35271, 45061, 46445, 62110]
    for p in open_nums:
        h.upsert_port(PortInfo(port=p, state="open", service="http"))
    rec = IntelEngine._new_record.__func__(None, ip) if hasattr(IntelEngine._new_record, "__func__") else {
        "ip": ip,
        "host": h.to_dict(),
        "custom_name": "",
        "note": "",
        "mac_history": [],
        "timeline": [],
        "snapshots": [],
        "sources": [],
        "port_states": {},
        "first_seen_ts": time.time(),
        "last_ingest_ts": time.time(),
    }
    rec["host"] = h.to_dict()
    pst = {}
    for p in range(1, 65536):
        pst[str(p)] = {
            "state": "open" if p in open_nums else "closed",
            "ts": time.time(),
            "proto": "tcp",
        }
    rec["port_states"] = pst
    return {
        "records": {ip: rec},
        "source_files": {},
        "network_context": {"gateway": "192.168.0.1", "primary_ip": "192.168.0.100", "primary_interface": "WLAN"},
        "saved_at": time.time(),
    }


def test_service_name_pure_memory_and_fast() -> None:
    """全量遍历 65,535 个端口查服务名必须纯内存完成（旧代码此处需数分钟）。"""

    # 预热加载字典
    assert SERVICE_DB.service_name(80) == "http"
    assert SERVICE_DB.service_name(443) == "https"
    t0 = time.perf_counter()
    for p in range(1, 65536):
        SERVICE_DB.service_name(p)
    elapsed = time.perf_counter() - t0
    # 纯内存 6.5 万次 dict.get 应在几十毫秒级；放宽到 1.5 秒作为 CI/慢机护栏
    assert elapsed < 1.5, f"service_name 全端口遍历耗时异常：{elapsed:.2f}s（疑似仍调用系统 getservbyport）"


def test_full_portscan_ingest_keeps_port_states_bounded(tmp_path: Path) -> None:
    """全端口扫描汇入后 port_states 保持有界、磁盘文件体积可控，且差集对比仍然准确。"""

    eng = IntelEngine(storage_dir=tmp_path)
    ip = "192.168.50.20"
    h1 = HostInfo(ip=ip, status="up")
    for p in (80, 3389, 8080):
        h1.upsert_port(PortInfo(port=p, state="open", service=SERVICE_DB.service_name(p)))
    eng.ingest_hosts([h1], label="第一轮", snapshot=True)

    # 第二轮模拟 1-65535 全端口扫描：只有 80 和 8080 开放，3389 本轮关闭，其余 65,532 个端口从未开放
    h2 = HostInfo(ip=ip, status="up")
    for p in (80, 8080):
        h2.upsert_port(PortInfo(port=p, state="open"))
    tested = set(range(1, 65536))
    t0 = time.perf_counter()
    eng.ingest_hosts([h2], label="全端口扫描", ports_observed=True, snapshot=True, tested_ports_map={ip: tested}, save=False)
    ingest_s = time.perf_counter() - t0

    rec = eng.records[ip]
    # port_states 只含 3 个历史开放端口（80/8080 open，3389 closed），绝不包含其余 65,532 个陌生 closed 端口
    assert len(rec["port_states"]) <= 10, f"port_states 条目过多：{len(rec['port_states'])}"
    assert rec["port_states"]["3389"]["state"] == "closed"
    assert eng.get_host_full(ip)["current_open_ports"] == [80, 8080]

    # 从未开放过的端口再次扫描关闭也不会产生新记录
    eng.ingest_hosts([h2], label="全端口复扫", tested_ports_map={ip: tested}, save=False)
    assert len(eng.records[ip]["port_states"]) <= 10
    assert ingest_s < 1.0, f"全端口 tested_ports_map 入库耗时过长：{ingest_s:.2f}s"

    eng._dirty_assets = True
    eng.flush()
    size_kb = (tmp_path / "intel_assets.json").stat().st_size / 1024
    assert size_kb < 100, f"全端口扫描后 intel_assets.json 体积异常：{size_kb:.1f} KB"


def test_legacy_bloated_json_auto_pruned_on_load(tmp_path: Path) -> None:
    """旧版含 65,535 条 port_states 的 JSON 在加载时自动瘦身迁移，不丢失开放端口。"""

    bloated = _make_bloated_assets_dict()
    assets_path = tmp_path / "intel_assets.json"
    assets_path.write_text(json.dumps(bloated, ensure_ascii=False, indent=1), encoding="utf-8")
    assert assets_path.stat().st_size > 4 * 1024 * 1024  # 确认初始大于 4MB，复现事故规模

    eng = IntelEngine(storage_dir=tmp_path)
    rec = eng.records["192.168.0.102"]
    non_open = [k for k, v in rec["port_states"].items() if not str(v.get("state", "")).startswith("open")]
    assert len(non_open) <= MAX_CLOSED_PORT_STATES
    assert set(eng.get_host_full("192.168.0.102")["current_open_ports"]) == {35271, 45061, 46445, 62110}

    eng.flush()
    assert assets_path.stat().st_size < 300 * 1024, "迁移瘦身后的落盘文件仍过大"


def test_device_page_refresh_with_legacy_bloat_is_fast(qapp, tmp_path: Path) -> None:
    """设备分析台在载入历史膨胀数据（内存中构造 6.5 万条 port_states）时也能秒级刷新。"""

    from netscope.ui.pages.device_analysis import DeviceAnalysisPage
    from netscope.ui.state import AppContext

    ctx = AppContext()
    ctx.startup_auto_collect = False
    ctx.auto_intel_enabled = False
    # 立即将默认 IntelEngine 的脏标志清零并替换为 tmp_path 隔离实例，确保绝不写用户真实 %APPDATA%
    ctx.intel._dirty_assets = False
    ctx.intel._dirty_findings = False
    ctx.intel = IntelEngine(oui=ctx.oui, inventory=ctx.inventory, storage_dir=tmp_path / "intel")

    # 直接在内存里放入未经裁剪的 6.5 万条 port_states（极端最坏情况，绕过 _load 迁移）
    ip = "192.168.0.102"
    bloated = _make_bloated_assets_dict(ip)
    ctx.intel.records[ip] = bloated["records"][ip]

    page = DeviceAnalysisPage(ctx)
    page.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
    page.port_only_open_cb.setChecked(True)

    t0 = time.perf_counter()
    page.focus_device(ip)
    qapp.processEvents()
    elapsed_open = time.perf_counter() - t0
    assert elapsed_open < 3.0, f"默认“仅看开放端口”模式 load_device 耗时过长：{elapsed_open:.2f}s"
    assert page.port_table.rowCount() == 4

    # 极端情况：用户手动取消勾选“仅看当前记录开放端口”，此时内存里有 6.5 万条历史状态也必须快速响应
    # （v1.2.1 护栏：不得触发 O(N) 次 getservbyport，也不能把 6.5 万行全部塞进 QTableWidget —— set_rows 6.5 万行≈9.6s）
    t1 = time.perf_counter()
    page.port_only_open_cb.setChecked(False)
    page._load_ports_tab(ctx.intel.get_host_full(ip))
    qapp.processEvents()
    elapsed_all = time.perf_counter() - t1
    assert elapsed_all < 3.0, f"显示全部状态端口耗时异常：{elapsed_all:.2f}s（疑似未限制历史状态追踪行数或触发系统级端口查询）"
    assert page.port_table.rowCount() <= 510, f"历史状态追踪行数未做展示上限：{page.port_table.rowCount()}"
    assert "仅展示最近" in page.port_count_lbl.text()

    # 恢复默认避免影响其它测试
    page.port_only_open_cb.setChecked(True)
    ctx.intel._dirty_assets = False
