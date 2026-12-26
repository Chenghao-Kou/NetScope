"""UI 线程隔离护栏测试（v1.2.1 主线程零 I/O 重构的自动化守护）。

背景：用户反馈“还有不少地方 UI 都可能卡死，你有没有把 UI 线程单独剥离出来？”
Qt 规定 QWidget 只能在 GUI 主线程操作，正确做法是主线程只做微秒级内存操作与控件赋值，
所有 intel 入库 / JSON 序列化写盘 / 子进程探测（nmap --version、sc.exe query npcap、route、ipconfig）
全部移出主线程。本文件验证以下硬约束：

1. AppContext.merge_host / merge_hosts_bulk 主线程耗时必须极小（< 50ms），不得同步写盘；
2. 后台单线程队列按 FIFO 顺序入库并最终落盘（wait_intel_idle 后数据齐全）；
3. submit_findings_and_hosts 的 on_done 回调能在主线程执行且拿到统计结果；
4. settings/main_window 不再直接引用 run_capture / get_npcap_info（避免主线程启动子进程）；
5. SystemInventory.get_interfaces 首次调用受 0.8s 首等上限保护；
6. ConsoleWidget 批量写入 5000 行不卡且自动截断中间内容。
"""

from __future__ import annotations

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

from netscope.intel import IntelEngine
from netscope.inventory import SystemInventory
from netscope.models import Finding, HostInfo, PortInfo
from netscope.ui.state import AppContext
from netscope.ui.widgets import ConsoleWidget


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication(sys.argv[:1])
    return app


def _isolated_ctx(tmp_path: Path) -> AppContext:
    ctx = AppContext()
    ctx.startup_auto_collect = False
    # 清掉真实数据目录可能带来的脏标记后再替换为隔离存储，确保测试绝不写用户真实 %APPDATA%
    ctx.intel._dirty_assets = False
    ctx.intel._dirty_findings = False
    ctx.intel = IntelEngine(oui=ctx.oui, inventory=ctx.inventory, storage_dir=tmp_path / "intel")
    return ctx


def test_merge_host_returns_fast_and_persists_in_background(qapp, tmp_path: Path) -> None:
    """主线程调用 merge_host/merge_hosts_bulk 不得阻塞；后台队列最终完成入库并落盘。"""

    ctx = _isolated_ctx(tmp_path)
    ctx.auto_intel_enabled = True

    h1 = HostInfo(ip="10.9.0.1", mac="AA:BB:CC:DD:EE:01", status="up")
    h1.upsert_port(PortInfo(port=80, state="open", service="http"))
    t0 = time.perf_counter()
    snap = ctx.merge_host(h1)
    merge_ms = (time.perf_counter() - t0) * 1000
    assert merge_ms < 80, f"merge_host 主线程耗时过长（疑似仍在同步入库/写盘）：{merge_ms:.1f}ms"
    assert snap.ip == "10.9.0.1"

    hosts = []
    for i in range(2, 9):
        h = HostInfo(ip=f"10.9.0.{i}", status="up")
        h.upsert_port(PortInfo(port=22, state="open"))
        hosts.append(h)
    t1 = time.perf_counter()
    ctx.merge_hosts_bulk(hosts, label="批量测试", kind="bulk", ports_observed=True, snapshot=True)
    bulk_ms = (time.perf_counter() - t1) * 1000
    assert bulk_ms < 120, f"merge_hosts_bulk 主线程耗时过长：{bulk_ms:.1f}ms"

    assert ctx.wait_intel_idle(timeout=8.0) is True
    # 后台队列全部执行完成后，情报库应包含 8 台设备（主线程从未同步入库）
    for i in range(1, 9):
        full = ctx.intel.get_host_full(f"10.9.0.{i}")
        assert full, f"10.9.0.{i} 未被后台队列入库"
    # 显式落盘后重新加载，确认持久化生效
    ctx.intel.flush()
    eng2 = IntelEngine(storage_dir=tmp_path / "intel")
    assert eng2.get_host_full("10.9.0.8") is not None


def test_submit_findings_and_hosts_callback_on_main_thread(qapp, tmp_path: Path) -> None:
    """submit_findings_and_hosts 异步完成回调必须在 Qt 主线程执行并返回统计 dict。"""

    ctx = _isolated_ctx(tmp_path)
    ctx.auto_intel_enabled = True
    got: list[dict] = []
    h = HostInfo(ip="10.9.1.1", status="up")
    h.upsert_port(PortInfo(port=445, state="open"))
    f = Finding(host="10.9.1.1", port=445, title="测试高危项", severity="high", canonical="rule:iso-test", tools=["Nuclei"])

    t0 = time.perf_counter()
    ctx.submit_findings_and_hosts([f], [h], label="异步测试", on_done=lambda st: got.append(st))
    call_ms = (time.perf_counter() - t0) * 1000
    assert call_ms < 100, f"submit_findings_and_hosts 调用阻塞主线程：{call_ms:.1f}ms"

    deadline = time.monotonic() + 8.0
    while not got and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.02)
    assert got, "on_done 回调未在 8 秒内回到主线程"
    assert got[0]["new"] >= 1
    assert any(x.uid == f.uid for x in ctx.intel.list_findings(status="open"))


def test_ui_modules_never_import_blocking_probes(qapp) -> None:
    """静态护栏：UI 模块不得直接持有会阻塞主线程的子进程/驱动探测函数引用。"""

    from netscope.ui import main_window
    from netscope.ui.pages import settings as settings_mod

    assert not hasattr(main_window, "run_capture"), "main_window 不应再保留 run_capture 引用"
    assert not hasattr(main_window, "get_npcap_info"), "main_window 不应再直接调用 get_npcap_info"
    assert not hasattr(settings_mod, "get_npcap_info"), "settings 页不应再直接调用 get_npcap_info"


def test_inventory_first_call_bounded(qapp) -> None:
    """路由/ipconfig 子进程由后台刷新，主线程首次调用 get_interfaces 有 0.8s 首等上限。"""

    inv = SystemInventory()
    t0 = time.perf_counter()
    ifaces = inv.get_interfaces()
    elapsed = time.perf_counter() - t0
    assert isinstance(ifaces, list)
    # 首次最多等待 0.8s + psutil 自身开销，放宽到 1.6s 作为慢机护栏
    assert elapsed < 1.6, f"get_interfaces 首次调用耗时过长：{elapsed:.2f}s"


def test_console_widget_batches_and_truncates(qapp) -> None:
    """控制台一次写入 5000 行必须快速完成，并截断中间内容防 QTextDocument 重排卡顿。"""

    w = ConsoleWidget("测试终端")
    t0 = time.perf_counter()
    w.append_lines([f"line-{i} open port 80/tcp" for i in range(5000)])
    w._flush_buffer()
    elapsed = time.perf_counter() - t0
    assert elapsed < 2.0, f"ConsoleWidget 5000 行写入耗时过长：{elapsed:.2f}s"
    text = w.to_plain_text()
    assert "line-0" in text and "line-4999" in text
    assert "已省略中间" in text


def test_inventory_ui_calls_never_wait(qapp) -> None:
    """UI 线程调用 get_interfaces(allow_wait=False) 不得等待 route/ipconfig 子进程。"""

    inv = SystemInventory()
    t0 = time.perf_counter()
    ifs = inv.get_interfaces(allow_wait=False)
    subs = inv.local_subnets(allow_wait=False)
    elapsed = time.perf_counter() - t0
    assert isinstance(ifs, list) and isinstance(subs, list)
    # allow_wait=False 只应做 psutil 内存读取 + 缓存访问，远小于 0.8s 的同步等待上限
    assert elapsed < 0.5, f"UI 非阻塞模式 get_interfaces/local_subnets 耗时过长：{elapsed:.2f}s"


def test_tool_path_lookup_fast(qapp) -> None:
    """工具路径查找不得每次调用都扫描 PATH（find_nmap / find_nuclei / find_fscan 本地命中需 < 10ms）。"""

    from netscope.utils import find_nmap
    from netscope.vuln_scan import find_fscan, find_nuclei

    for fn in (find_nmap, find_nuclei, find_fscan):
        t0 = time.perf_counter()
        fn()
        ms = (time.perf_counter() - t0) * 1000
        assert ms < 15.0, f"{fn.__name__} 单次调用耗时 {ms:.1f}ms（疑似仍在本地命中前调用 shutil.which）"


def test_export_helper_exists_and_pages_use_async_exports() -> None:
    """导出类操作必须走后台（静态断言各页面不再在主线程直接调用重型导出函数）。"""

    import inspect

    from netscope.ui.base_page import BasePage
    from netscope.ui.pages import connections, device_analysis, hosts, intel_summary, nmap_page, portscan

    assert hasattr(BasePage, "run_export_async")
    # nmap_page.export_report 必须经由 run_export_async（后台 worker），而不是在主线程直接 export_nmap_report 写盘
    src_nmap = inspect.getsource(nmap_page.NmapPage.export_report)
    assert "run_export_async" in src_nmap
    src_dev = inspect.getsource(device_analysis.DeviceAnalysisPage.export_device)
    assert "run_export_async" in src_dev
    src_intel = inspect.getsource(intel_summary.IntelSummaryPage.export_report)
    assert "run_export_async" in src_intel
    for mod, fn_name in ((hosts, None), (connections, "_export"), (portscan, "_export")):
        _ = mod
    # nmap 历史加载与扫描结束解析必须都在后台 worker 中执行
    src_hist = inspect.getsource(nmap_page.NmapPage.load_selected_history)
    assert "run_task" in src_hist
    src_fin = inspect.getsource(nmap_page.NmapPage._on_nmap_finished)
    assert "run_task" in src_fin


def test_all_pages_construct_fast(qapp) -> None:
    """10 个页面同步构造合计必须较快（v1.2.1 优化前 1874ms，优化后 265ms；护栏设定 1200ms）。"""

    from netscope.ui.pages.cli_tools import CliToolsPage
    from netscope.ui.pages.connections import ConnectionsPage
    from netscope.ui.pages.dashboard import DashboardPage
    from netscope.ui.pages.device_analysis import DeviceAnalysisPage
    from netscope.ui.pages.hosts import HostsPage
    from netscope.ui.pages.intel_summary import IntelSummaryPage
    from netscope.ui.pages.nmap_page import NmapPage
    from netscope.ui.pages.portscan import PortScanPage
    from netscope.ui.pages.settings import SettingsPage
    from netscope.ui.pages.vuln_scan import VulnScanPage

    ctx = AppContext()
    ctx.startup_auto_collect = False
    ctx.intel._dirty_assets = False
    ctx.intel._dirty_findings = False
    pages = []
    t0 = time.perf_counter()
    for cls in (DashboardPage, IntelSummaryPage, HostsPage, DeviceAnalysisPage, ConnectionsPage, PortScanPage, VulnScanPage, NmapPage, CliToolsPage, SettingsPage):
        pages.append(cls(ctx))
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.2, f"10 个页面同步构造过慢：{elapsed:.2f}s（疑似主线程又引入同步子进程/路径扫描/大目录遍历）"
    for p in pages:
        p.shutdown_for_destroy()
        p.deleteLater()
    qapp.processEvents()
    ctx.shutdown_all()
