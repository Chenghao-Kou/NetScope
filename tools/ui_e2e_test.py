from __future__ import annotations

import json
import os
import sys
import time
import traceback
from pathlib import Path

# 使用原生 Windows QPA 加载真实中文字体，并通过 WA_DontShowOnScreen 避免在桌面弹出测试窗口
os.environ.pop("QT_QPA_PLATFORM", None)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PySide6.QtCore import QEventLoop, QTimer, Qt  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from netscope.ui.state import AppContext  # noqa: E402
from netscope.ui.main_window import MainWindow  # noqa: E402
from netscope.ui.nse_dialog import NseScriptPickerDialog  # noqa: E402
from netscope.ui.theme import apply_app_style  # noqa: E402

ERRORS: list[str] = []


def hook(exc_type, exc, tb) -> None:
    text = "".join(traceback.format_exception(exc_type, exc, tb))
    ERRORS.append(text)
    print("[UNHANDLED]", text, file=sys.stderr, flush=True)


sys.excepthook = hook


def pump_for(seconds: float) -> None:
    app = QApplication.instance()
    assert app is not None
    loop = QEventLoop()
    QTimer.singleShot(int(seconds * 1000), loop.quit)
    loop.exec()
    app.processEvents()


def pump_until(pred, timeout_s: float, label: str) -> bool:
    app = QApplication.instance()
    assert app is not None
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        app.processEvents()
        try:
            if pred():
                app.processEvents()
                return True
        except Exception:
            ERRORS.append(traceback.format_exc())
            return False
        pump_for(0.12)
    print(f"[TIMEOUT] 等待超时：{label}", flush=True)
    return False


def save_grab(widget, path: Path) -> None:
    QApplication.instance().processEvents()  # type: ignore[union-attr]
    pm = widget.grab()
    ok = pm.save(str(path), "PNG")
    print(f"截图 {path.name}: {'OK' if ok else 'FAIL'} ({pm.width()}x{pm.height()})", flush=True)


def main() -> int:
    global app
    from PySide6.QtGui import QFont

    app = QApplication(sys.argv[:1])
    app.setFont(QFont("Microsoft YaHei UI", 9))
    apply_app_style(app)
    ctx = AppContext()
    ctx.set_authorized(True)
    win = MainWindow(ctx)
    win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
    win.resize(1440, 900)
    win.show()
    pump_for(0.4)

    shots = ROOT / "screenshots"
    shots.mkdir(exist_ok=True)
    summary: dict = {}

    # 1. 仪表盘
    win.navigate("dashboard")
    dash = win.pages["dashboard"]
    pump_for(1.2)
    dash.refresh()
    pump_for(1.3)
    save_grab(win, shots / "01_dashboard.png")

    # 2. 连接与接口
    win.navigate("connections")
    pump_for(1.6)
    conn_page = win.pages["connections"]
    summary["conn_rows"] = conn_page.table.rowCount()
    summary["iface_rows"] = conn_page.iface_table.rowCount()
    save_grab(win, shots / "02_connections.png")

    # 3. 内网主机发现（真实扫描默认勾选的本机网段）
    win.navigate("hosts")
    hp = win.pages["hosts"]
    pump_for(0.4)
    print("开始真实内网扫描（通过 HostsPage 界面入口）…", flush=True)
    hp.start_scan()
    pump_for(0.5)
    ok_hosts = pump_until(lambda: hp.start_btn.isEnabled(), 120, "HostsPage scan finished")
    summary["hosts_scan_completed"] = ok_hosts
    summary["hosts_found_in_store"] = len(ctx.hosts)
    summary["hosts_table_rows"] = hp.table.rowCount()
    # 选中网关（若有），展示信息丰富的详情
    selected_gw = False
    for r in range(hp.table.rowCount()):
        it = hp.table.item(r, 0)
        if it and it.text() == hp._pick_local_ip()[:0] + (ctx.inventory.primary_interface().gateway if ctx.inventory.primary_interface() else ""):
            hp.table.selectRow(r)
            selected_gw = True
            break
    if not selected_gw and hp.table.rowCount() > 0:
        hp.table.selectRow(0)
    hp.detail_tabs.setCurrentIndex(0)
    pump_for(0.4)
    save_grab(win, shots / "03_hosts.png")
    hp.detail_tabs.setCurrentIndex(2)
    pump_for(0.2)
    save_grab(win, shots / "03b_hosts_evidence.png")
    hp.detail_tabs.setCurrentIndex(0)

    # 4. 端口扫描器
    win.navigate("ports")
    pp = win.pages["ports"]
    pump_for(0.3)
    gw = ctx.inventory.primary_interface().gateway or "192.168.0.1"
    pp.configure_external(gw, "22,23,25,53,80,135,139,443,445,3389,8080,8443", auto_start=False)
    print(f"开始真实端口扫描 {gw} …", flush=True)
    pp.start_scan()
    pump_for(0.4)
    ok_ports = pump_until(lambda: pp.start_btn.isEnabled(), 45, "PortScanPage finished")
    summary["portscan_completed"] = ok_ports
    summary["portscan_open_found"] = len(pp.results)
    pump_for(0.3)
    save_grab(win, shots / "04_portscan.png")

    # 5. Nmap 工作台（真实执行 service 预设）
    win.navigate("nmap")
    np = win.pages["nmap"]
    pump_for(0.3)
    np.configure_external(gw, "service", "22,25,80,443,8080", False)
    print("开始真实 Nmap 服务识别…", flush=True)
    np.start_scan()
    pump_for(0.5)
    ok_nmap = pump_until(lambda: np.current_report is not None and np.start_btn.isEnabled(), 90, "NmapPage scan finished")
    summary["nmap_completed"] = ok_nmap
    summary["nmap_report_hosts"] = len(np.current_report.hosts) if np.current_report else 0
    # 终端页截图
    np.right_tabs.setCurrentIndex(0)
    pump_for(0.2)
    save_grab(win, shots / "05_nmap_terminal.png")
    # 结构化结果页截图
    np.right_tabs.setCurrentIndex(1)
    if np.hosts_table.rowCount():
        np.hosts_table.selectRow(0)
        if np.ports_table.rowCount():
            # 优先选开放端口
            for r in range(np.ports_table.rowCount()):
                if np.ports_table.item(r, 2) and np.ports_table.item(r, 2).text().startswith("open"):
                    np.ports_table.selectRow(r)
                    break
    pump_for(0.3)
    save_grab(win, shots / "05b_nmap_results.png")

    # NSE 脚本选择器对话框
    dlg = NseScriptPickerDialog(ctx.nmap_path, "smb-os-discovery,nbstat", win)
    dlg.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
    dlg.show()
    dlg.search_edit.setText("smb")
    pump_for(0.5)
    save_grab(dlg, shots / "05c_nse_picker.png")
    dlg.close()
    dlg.deleteLater()

    # 6. 命令行工具箱
    win.navigate("cli")
    cp = win.pages["cli"]
    pump_for(0.3)
    cp.load_and_run("ping", {"target": gw, "count": 3, "timeout_ms": 1000, "size": 0, "ttl": 0, "resolve": False, "forever": False}, True)
    pump_for(0.5)
    ok_cli = pump_until(lambda: cp.run_btn.isEnabled(), 25, "CLI ping finished")
    summary["cli_completed"] = ok_cli
    summary["cli_output_chars"] = len(cp.console.to_plain_text())
    pump_for(0.2)
    save_grab(win, shots / "06_cli_tools.png")

    # 7. 设置与诊断
    win.navigate("settings")
    pump_for(0.7)
    save_grab(win, shots / "07_settings.png")

    # 侧边栏折叠冒烟
    win.toggle_sidebar()
    pump_for(0.2)
    win.toggle_sidebar()
    pump_for(0.2)

    summary["unhandled_errors"] = ERRORS
    summary["ok"] = (
        not ERRORS
        and summary["conn_rows"] > 0
        and summary["hosts_scan_completed"]
        and summary["hosts_found_in_store"] > 0
        and summary["portscan_completed"]
        and summary["nmap_completed"]
        and summary["cli_completed"]
    )
    (shots / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)

    win.close()
    ctx.shutdown_all()
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
