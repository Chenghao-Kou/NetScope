from __future__ import annotations

import json
import os
import sys
import time
import traceback
from pathlib import Path

# 原生 Windows QPA 加载真实中文字体，WA_DontShowOnScreen 避免桌面弹窗
os.environ.pop("QT_QPA_PLATFORM", None)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PySide6.QtCore import QEventLoop, QTimer, Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication

from netscope.models import HostInfo, PortInfo
from netscope.ui.state import AppContext
from netscope.ui.main_window import MainWindow
from netscope.ui.theme import apply_app_style

ERRORS: list[str] = []


def hook(et, ev, tb):
    txt = "".join(traceback.format_exception(et, ev, tb))
    ERRORS.append(txt)
    print("[UNHANDLED]", txt, flush=True)


sys.excepthook = hook


def pump(seconds: float) -> None:
    app = QApplication.instance()
    loop = QEventLoop()
    QTimer.singleShot(int(seconds * 1000), loop.quit)
    loop.exec()
    app.processEvents()


def pump_until(pred, timeout_s: float, label: str) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        QApplication.instance().processEvents()
        try:
            if pred():
                QApplication.instance().processEvents()
                return True
        except Exception:
            ERRORS.append(traceback.format_exc())
            return False
        pump(0.15)
    print(f"[TIMEOUT] {label}", flush=True)
    return False


def grab(widget, path: Path) -> None:
    QApplication.instance().processEvents()
    ok = widget.grab().save(str(path), "PNG")
    print(f"截图 {path.name}: {'OK' if ok else 'FAIL'}", flush=True)


SAMPLE_OPENVAS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<report id="e2e-sample">
  <results>
    <result id="sr1">
      <name>示例导入-Apache HTTP Server 路径穿越测试</name>
      <severity>7.5</severity><threat>High</threat>
      <host><ip>192.0.2.50</ip></host><port>443/tcp</port>
      <description>用于端到端验证的文档保留段(192.0.2.50)测试导入结果，验证后自动清理。</description>
      <solution>升级 Apache 并复核补丁</solution>
      <nvt><oid>1.3.6.1.4.1.25623.1.0.123456</oid><name>Sample Apache Test</name><refs><ref type="cve" id="CVE-2021-41773"/></refs></nvt>
    </result>
  </results>
</report>
"""


def main() -> int:
    app = QApplication(sys.argv[:1])
    app.setFont(QFont("Microsoft YaHei UI", 9))
    apply_app_style(app)
    ctx = AppContext()
    ctx.set_authorized(True)
    ctx.startup_auto_collect = False  # 由测试手动触发，方便精确断言

    win = MainWindow(ctx)
    win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
    win.resize(1440, 900)
    win.show()
    pump(0.4)

    shots = ROOT / "screenshots"
    shots.mkdir(exist_ok=True)
    summary: dict = {}

    gw = ctx.inventory.primary_interface().gateway or "192.168.0.1"
    summary["gateway"] = gw

    # ---- 1. 情报自动收集（本机上下文 + 历史报告） ----
    win.navigate("intel")
    ipage = win.pages["intel"]
    pump(0.4)
    print("触发情报自动收集…", flush=True)
    ipage.collect_existing_info()
    pump(0.3)
    ok_auto = pump_until(lambda: not safe_running_ref(ipage._collect_worker), 90, "auto collect")
    summary["auto_collect_ok"] = ok_auto
    summary["devices_after_auto_collect"] = len(ctx.intel.list_devices())
    ipage.tabs.setCurrentIndex(0)
    pump(0.4)
    grab(win, shots / "v2_01_intel_after_autocollect.png")

    # ---- 2. 漏洞扫描页：真实四引擎并发（Nmap NSE + 原生基线 + Nuclei + fscan） ----
    win.navigate("vuln")
    vp = win.pages["vuln"]
    pump(0.4)
    vp.scope_mode_combo.setCurrentIndex(1)  # custom，只测网关避免大范围耗时
    vp.target_edit.setText(gw)
    vp.ports_extra_edit.setText("22,25,53,80,443,8080")
    # 保持四引擎勾选（默认已开），在线 vulners 与 OpenVAS 未配置不勾
    vp.eng_cbs["nse"].setChecked(True)
    vp.eng_cbs["baseline"].setChecked(True)
    vp.eng_cbs["nuclei"].setChecked(True)
    vp.eng_cbs["fscan"].setChecked(True)
    vp.eng_cbs["vulners"].setChecked(False)
    vp.eng_cbs["openvas"].setChecked(False)
    vp.fbrowser.status_combo.setCurrentIndex(1)  # 全部状态

    print(f"开始通过漏洞扫描页面按钮发起多工具联合扫描 {gw} …", flush=True)
    vp.start_btn.click()
    # 跑到 6 秒抓一张“多引擎并发进行中”截图
    pump(6.0)
    summary["vuln_running_during_capture"] = bool(vp._worker and vp._worker.isRunning())
    summary["engine_cards_snapshot"] = {k: v[1].text() for k, v in vp.engine_cards.items()}
    grab(win, shots / "v2_02_vuln_engines_running.png")

    ok_vuln = pump_until(lambda: vp.start_btn.isEnabled() and vp.stop_btn.isEnabled() is False, 240, "vuln multi-tool done")
    pump(1.0)
    vp.tabs.setCurrentIndex(0)
    pump(0.3)
    grab(win, shots / "v2_03_vuln_scan_done.png")
    vp.tabs.setCurrentIndex(1)
    pump(0.2)
    grab(win, shots / "v2_03b_vuln_terminal.png")
    vp.tabs.setCurrentIndex(0)
    summary["multi_vuln_completed"] = ok_vuln
    summary["findings_in_intel_after_vuln"] = len(ctx.intel.list_findings(status="all"))

    # ---- 3. OpenVAS XML 导入合并验证（测完清理 192.0.2.50 示例数据） ----
    tmp_xml = ROOT / "tests" / "_e2e_sample_openvas.xml"
    tmp_xml.write_text(SAMPLE_OPENVAS_XML, encoding="utf-8")
    try:
        before_n = len(ctx.intel.list_findings(status="all"))
        r_imp = ctx.intel.import_report_file(tmp_xml, source_kind="e2e_test")
        after_n = len(ctx.intel.list_findings(status="all"))
        summary["openvas_import_new_finding"] = (after_n == before_n + 1 and r_imp["findings_ingested"] == 1)
        vp.fbrowser.reload()
        # 选中该条 OpenVAS 导入风险展示详情证据
        for r in range(vp.fbrowser.table.rowCount()):
            c1 = vp.fbrowser.table.item(r, 1)
            if c1 and c1.text() == "192.0.2.50":
                vp.fbrowser.table.selectRow(r)
                break
        pump(0.4)
        grab(win, shots / "v2_04_openvas_import_detail.png")
    finally:
        # 清理测试示例记录（192.0.2.50 为 RFC5737 文档保留段）
        sample_uids = [f.uid for f in ctx.intel.list_findings(status="all") if f.host == "192.0.2.50"]
        ctx.intel.remove_findings(sample_uids)
        ctx.intel.remove_hosts(["192.0.2.50"])
        ctx.intel.flush()
        ctx.intel_changed.emit()
        # 临时 XML 移入回收站（按用户偏好）
        import subprocess

        subprocess.run(
            [sys.executable, r"C:\Users\User\.workbuddy\scripts\trash.py", str(tmp_xml)],
            env={**os.environ, "PYTHONIOENCODING": "utf-8"}, check=False,
        )

    # ---- 4. MITRE 官方 CVE API 查询验证 ----
    from netscope.vuln_scan import query_mitre_cve

    try:
        cve_info = query_mitre_cve("CVE-2021-41773")
        summary["mitre_cve_query_ok"] = bool(cve_info.get("description") and "CVE" in cve_info.get("cve", ""))
        summary["mitre_cve_sample_cvss"] = cve_info.get("cvss")
    except Exception as exc:
        summary["mitre_cve_query_ok"] = False
        summary["mitre_cve_error"] = str(exc)

    # ---- 5. 设备分析台：深度分析与快照/时间线 ----
    win.navigate("device")
    dp = win.pages["device"]
    dp.focus_device(gw)
    dp.custom_name_edit.setText("主路由设备")
    dp.note_edit.setText("端到端验证自动备注（可删除）")
    dp.save_notes()
    pump(0.2)
    print(f"开始设备分析台深度分析 {gw} …", flush=True)
    dp.deep_btn.click()
    pump(0.5)
    ok_deep = pump_until(lambda: dp.deep_btn.isEnabled(), 120, "device deep analysis")
    summary["device_deep_ok"] = ok_deep
    dp.tabs.setCurrentIndex(0)
    pump(0.3)
    grab(win, shots / "v2_05_device_overview.png")
    dp.tabs.setCurrentIndex(1)
    pump(0.2)
    grab(win, shots / "v2_05b_device_ports.png")
    dp.tabs.setCurrentIndex(3)
    pump(0.2)
    grab(win, shots / "v2_05c_device_timeline.png")
    summary["device_note_persisted"] = ctx.intel.get_host_full(gw).get("custom_name") == "主路由设备"

    # ---- 6. 情报汇总中心（风险 + 快照 + 时间线全部真实数据） ----
    win.navigate("intel")
    pump(0.5)
    ipage.tabs.setCurrentIndex(0)
    pump(0.3)
    grab(win, shots / "v2_06_intel_summary_rich.png")
    ipage.tabs.setCurrentIndex(1)
    ipage.fbrowser.status_combo.setCurrentIndex(1)
    pump(0.3)
    grab(win, shots / "v2_06b_intel_findings_ledger.png")
    ipage.tabs.setCurrentIndex(2)
    pump(0.2)
    grab(win, shots / "v2_06c_intel_sources.png")

    # ---- 7. 跨页信号跳转验证 ----
    ctx.device_requested.emit(gw)
    pump(0.2)
    summary["jump_to_device_ok"] = win.current_page_key == "device" and dp.current_ip == gw
    ctx.vuln_requested.emit(gw, False)
    pump(0.2)
    summary["jump_to_vuln_ok"] = win.current_page_key == "vuln" and gw in vp.target_edit.text()

    # ---- 8. 真实导出报告验证 ----
    out_dir = ROOT / "reports_preview"
    out_dir.mkdir(exist_ok=True)
    from netscope.intel_reports import export_device_report, export_global_intel_report

    p_global = export_global_intel_report(
        ctx.intel.analysis_summary(), ctx.intel.list_devices(), ctx.intel.list_findings(status="all"),
        ctx.intel.source_file_list(), out_dir / "sample_global_intel_report.html", "html",
    )
    full_gw = ctx.intel.get_host_full(gw)
    p_dev = export_device_report(full_gw, ctx.intel.compare_ip_snapshots(gw), out_dir / f"sample_device_{gw}.html", "html")
    summary["export_reports_ok"] = p_global.stat().st_size > 3000 and p_dev.stat().st_size > 2000

    summary["unhandled_errors"] = ERRORS
    summary["ok"] = (
        not ERRORS
        and ok_auto and summary["devices_after_auto_collect"] > 0
        and ok_vuln
        and summary["openvas_import_new_finding"]
        and summary["mitre_cve_query_ok"]
        and ok_deep and summary["device_note_persisted"]
        and summary["jump_to_device_ok"] and summary["jump_to_vuln_ok"]
        and summary["export_reports_ok"]
    )
    (shots / "v2_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)

    win.close()
    ctx.shutdown_all()
    return 0 if summary["ok"] else 1


def safe_running_ref(w) -> bool:
    if w is None:
        return False
    try:
        return bool(w.isRunning())
    except RuntimeError:
        return False


if __name__ == "__main__":
    raise SystemExit(main())
