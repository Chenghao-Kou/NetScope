"""英文界面翻译覆盖率抽查：在 en-US 下构造主窗口，遍历全部控件文本，统计仍含中文的可见文本。"""

from __future__ import annotations

import os
import re
import sys
from collections import Counter
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PySide6.QtWidgets import QAbstractButton, QApplication, QComboBox, QLabel, QLineEdit, QTableWidget, QTabWidget, QWidget

CJK = re.compile(r"[\u4e00-\u9fff]")

from netscope import i18n
from netscope.ui.i18n_qt import install_qt_translator

install_qt_translator()
# AppContext 会按 --lang > NETSCOPE_LANG > settings.json 决定启动语言；用环境变量强制英文界面做抽查
os.environ["NETSCOPE_LANG"] = "en-US"
i18n.set_language("en-US", notify=False)

from netscope.ui.main_window import MainWindow
from netscope.ui.state import AppContext
from netscope.ui.theme import apply_app_style


def main() -> int:
    app = QApplication.instance() or QApplication(sys.argv[:1])
    apply_app_style(app)
    ctx = AppContext()
    ctx.startup_auto_collect = False
    ctx.auto_intel_enabled = False
    win = MainWindow(ctx)
    win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)  # type: ignore[attr-defined]
    win.resize(1440, 900)
    win.show()
    app.processEvents()

    remain = Counter()
    total = 0
    flagged = []

    def scan_text(t: str, where: str) -> None:
        nonlocal total
        if not isinstance(t, str) or not t.strip():
            return
        total += 1
        if CJK.search(t):
            remain[t] += 1
            flagged.append((where, t))

    for key, page in win.pages.items():
        win.navigate(key)
        app.processEvents()
        # collect widgets under current page
        for w in page.findChildren(QWidget):
            if isinstance(w, QLabel):
                scan_text(w.text(), f"{key}:QLabel")
            elif isinstance(w, QAbstractButton):
                scan_text(w.text(), f"{key}:{type(w).__name__}")
                scan_text(w.toolTip(), f"{key}:{type(w).__name__}.tip")
            elif isinstance(w, QLineEdit):
                scan_text(w.placeholderText(), f"{key}:QLineEdit.ph")
            elif isinstance(w, QComboBox):
                for i in range(w.count()):
                    scan_text(w.itemText(i), f"{key}:QComboBox")
            elif isinstance(w, QTabWidget):
                for i in range(w.count()):
                    scan_text(w.tabText(i), f"{key}:QTabWidget")
            elif isinstance(w, QTableWidget):
                for c in range(w.columnCount()):
                    hi = w.horizontalHeaderItem(c)
                    if hi is not None:
                        scan_text(hi.text(), f"{key}:QTableWidget.header")
                for r in range(min(w.rowCount(), 6)):
                    for c in range(w.columnCount()):
                        it = w.item(r, c)
                        if it is not None:
                            scan_text(it.text(), f"{key}:QTableWidget.cell")

    print(f"scanned text items: {total}, still-Chinese items: {sum(remain.values())}, unique: {len(remain)}")
    for t, n in remain.most_common(60):
        print(f"  [{n}] {t[:100]!r}")
    win.close()
    ctx.shutdown_all()
    return 0


if __name__ == "__main__":
    from PySide6.QtCore import Qt  # noqa: E402

    raise SystemExit(main())
