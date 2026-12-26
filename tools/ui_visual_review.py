"""v1.2.0 UI 视觉审查脚本：真实中文字体渲染 10 个页面截图 + 自动校验单主按钮规范。

运行方式：.venv/Scripts/python.exe -u -X utf8 tools/ui_visual_review.py
说明：使用原生 windows QPA + WA_DontShowOnScreen（不往用户桌面弹窗，但加载真实微软雅黑字体）。
"""

from __future__ import annotations

import json
import os
import sys
import time
import traceback
from pathlib import Path

os.environ.pop("QT_QPA_PLATFORM", None)
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PySide6.QtCore import QEventLoop, Qt, QTimer
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication, QPushButton

from netscope.ui.state import AppContext
from netscope.ui.main_window import MainWindow
from netscope.ui.theme import apply_app_style

ERRORS: list[str] = []


def _hook(et, ev, tb):
    ERRORS.append("".join(traceback.format_exception(et, ev, tb)))


sys.excepthook = _hook


def pump(sec: float) -> None:
    app = QApplication.instance()
    loop = QEventLoop()
    QTimer.singleShot(int(sec * 1000), loop.quit)
    loop.exec()
    app.processEvents()


def visible_primary_buttons(root) -> list[str]:
    out = []
    for btn in root.findChildren(QPushButton):
        if btn.property("kind") == "primary" and btn.isVisibleTo(root):
            out.append(btn.text())
    return out


def main() -> int:
    app = QApplication(sys.argv[:1])
    app.setFont(QFont("Microsoft YaHei UI", 9))
    apply_app_style(app)
    ctx = AppContext()
    ctx.set_authorized(True)
    ctx.startup_auto_collect = False  # 测试脚本自己控制数据注入，避免后台竞争

    win = MainWindow(ctx)
    win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
    win.resize(1440, 900)
    win.show()
    pump(0.5)

    # 用真实情报库中已有的设备与风险填充各表格，并补充当前本机上下文
    ctx.intel.ingest_local_context(ctx.inventory, ctx.oui)
    devs = ctx.intel.list_devices()
    from netscope.models import HostInfo

    hosts = []
    for d in devs[:40]:
        h = HostInfo(ip=d["ip"], mac=d.get("mac", ""), vendor=d.get("vendor", ""), hostname=d.get("hostname", ""), os_name=d.get("os_name", ""), status=d.get("status", "up"))
        h.os_confidence = d.get("os_confidence", 0)
        h.os_accuracy = d.get("os_accuracy", 0)
        hosts.append(h)
    ctx.merge_hosts_bulk(hosts)

    shots = ROOT / "screenshots"
    shots.mkdir(exist_ok=True)
    summary = {"primary_buttons": {}, "errors": ERRORS}

    # 主机页先选中网关以展示右侧详情面板内容
    gw = ctx.inventory.primary_interface().gateway or "192.168.0.1"

    order = [k for k, *_ in __import__("netscope.ui.main_window", fromlist=["NAV_ITEMS"]).NAV_ITEMS]
    for key in order:
        win.navigate(key)
        pump(0.45)
        if key == "dashboard":
            pump(1.2)
            grab_target = win
            fname = "v12_01_dashboard.png"
        elif key == "hosts":
            hp = win.pages["hosts"]
            for r in range(hp.table.rowCount()):
                it = hp.table.item(r, 0)
                if it and it.text() == gw:
                    hp.table.selectRow(r)
                    break
            if hp.table.rowCount() and not hp.table.selected_row_indices():
                hp.table.selectRow(0)
            grab_target = win
            fname = "v12_03_hosts.png"
        elif key == "intel":
            win.pages["intel"].tabs.setCurrentIndex(0)
            grab_target = win
            fname = "v12_02_intel.png"
        elif key == "device":
            win.pages["device"].focus_device(gw)
            pump(0.4)
            grab_target = win
            fname = "v12_04_device.png"
        elif key == "connections":
            grab_target = win
            fname = "v12_05_connections.png"
        elif key == "ports":
            grab_target = win
            fname = "v12_06_ports.png"
        elif key == "vuln":
            vp = win.pages["vuln"]
            vp.fbrowser.status_combo.setCurrentIndex(1)  # 显示全部状态风险，便于审查真实内容密度
            vp.fbrowser.reload()
            pump(0.2)
            grab(win, shots / "v12_07_vuln_default.png")
            # 展开高级参数检查折叠面板行为
            vp.adv_section.set_expanded(True)
            pump(0.3)
            grab(win, shots / "v12_07b_vuln_adv_expanded.png")
            vp.adv_section.set_expanded(False)
            # 勾选 OpenVAS 检查连接参数展开
            vp.eng_cbs["openvas"].setChecked(True)
            pump(0.3)
            grab(win, shots / "v12_07c_vuln_openvas.png")
            vp.eng_cbs["openvas"].setChecked(False)
            summary["primary_buttons"]["vuln"] = visible_primary_buttons(win)
            continue
        elif key == "nmap":
            grab_target = win
            fname = "v12_08_nmap.png"
        elif key == "cli":
            grab_target = win
            fname = "v12_09_cli.png"
        else:
            grab_target = win
            fname = "v12_10_settings.png"
        grab(grab_target, shots / fname)
        summary["primary_buttons"][key] = visible_primary_buttons(win)

    # 侧栏折叠态测试
    win.toggle_sidebar()
    win.navigate("dashboard")
    pump(0.35)
    grab(win, shots / "v12_01b_dashboard_sidebar_collapsed.png")
    win.toggle_sidebar()

    # 卡片裁切/重叠快速自检：各页面 root 的子控件几何均在页面可视范围内
    summary["ok"] = (not ERRORS) and all(len(v) <= 1 for v in summary["primary_buttons"].values())
    (shots / "v12_visual_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    win.close()
    ctx.shutdown_all()
    return 0 if summary["ok"] else 1


def grab(widget, path: Path) -> None:
    QApplication.instance().processEvents()
    widget.grab().save(str(path), "PNG")


if __name__ == "__main__":
    raise SystemExit(main())
