from __future__ import annotations

import re

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
)

from ..nmap_runner import CAUTION_SCRIPT_CATEGORIES, RISKY_SCRIPT_CATEGORIES, load_nse_catalog
from .widgets import make_button


from PySide6.QtWidgets import QDialog  # noqa: E402


class NseScriptPickerDialog(QDialog):
    def __init__(self, nmap_path: str, initial_text: str = "", parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Nmap NSE 脚本库选择器")
        self.resize(960, 660)
        self.catalog = load_nse_catalog(nmap_path)
        self.by_id = {s.id: s for s in self.catalog}
        self.all_categories = sorted({c for s in self.catalog for c in s.categories})

        raw_tokens = [t for t in re.split(r"[,\s]+", (initial_text or "").strip()) if t]
        self.checked_ids: set[str] = set()
        self.extra_tokens: list[str] = []
        for tok in raw_tokens:
            clean = tok.lstrip("+")
            if clean in self.by_id:
                self.checked_ids.add(clean)
            else:
                self.extra_tokens.append(tok)

        lay = QVBoxLayout(self)
        filter_row = QHBoxLayout()
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("搜索脚本名称关键字，如 smb、http、ssl、ssh…")
        self.search_edit.textChanged.connect(self._apply_filter)
        filter_row.addWidget(self.search_edit, 3)

        self.cat_combo = QComboBox()
        self.cat_combo.addItem("全部类别", "")
        for c in self.all_categories:
            tag = " [高风险]" if c in RISKY_SCRIPT_CATEGORIES else (" [注意]" if c in CAUTION_SCRIPT_CATEGORIES else "")
            self.cat_combo.addItem(f"{c}{tag}", c)
        self.cat_combo.currentIndexChanged.connect(self._apply_filter)
        filter_row.addWidget(self.cat_combo, 2)

        self.risk_combo = QComboBox()
        self.risk_combo.addItem("全部风险级别", "all")
        self.risk_combo.addItem("仅低风险（safe / discovery 等）", "low")
        self.risk_combo.addItem("仅含注意或高风险类别", "risk")
        self.risk_combo.currentIndexChanged.connect(self._apply_filter)
        filter_row.addWidget(self.risk_combo, 2)
        lay.addLayout(filter_row)

        info_row = QHBoxLayout()
        self.extra_label = QLabel("")
        self.extra_label.setWordWrap(True)
        self.extra_label.setProperty("kind", "muted")
        self._update_extra_label()
        info_row.addWidget(self.extra_label, 1)
        info_row.addWidget(make_button("清除保留的类别/通配符", on_click=self._clear_extra))
        lay.addLayout(info_row)

        self.tree = QTreeWidget()
        self.tree.setColumnCount(4)
        self.tree.setHeaderLabels(["选择", "脚本名称", "类别", "风险级别"])
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.header().setStretchLastSection(False)
        self.tree.setColumnWidth(0, 52)
        self.tree.setColumnWidth(1, 230)
        self.tree.setColumnWidth(2, 320)
        self.tree.setColumnWidth(3, 190)
        self._items: list[QTreeWidgetItem] = []
        for s in self.catalog:
            rc = set(s.categories) & RISKY_SCRIPT_CATEGORIES
            cc = set(s.categories) & CAUTION_SCRIPT_CATEGORIES
            if rc:
                risk_text = "高: " + ", ".join(sorted(rc))
                color = "#f87171"
            elif cc:
                risk_text = "注意: " + ", ".join(sorted(cc))
                color = "#fbbf24"
            else:
                risk_text = "低（只读/发现/默认）"
                color = "#4ade80"

            item = QTreeWidgetItem(["", s.id, ", ".join(s.categories), risk_text])
            item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsSelectable)
            item.setCheckState(0, Qt.CheckState.Checked if s.id in self.checked_ids else Qt.CheckState.Unchecked)
            item.setData(1, Qt.ItemDataRole.UserRole, s.id)
            item.setData(3, Qt.ItemDataRole.UserRole, risk_text)
            item.setForeground(3, QColor(color))
            item.setToolTip(1, f"NSE 脚本 {s.filename}\n类别：{', '.join(s.categories)}\n风险：{risk_text}")
            self.tree.addTopLevelItem(item)
            self._items.append(item)
        self.tree.itemChanged.connect(self._on_item_changed)
        lay.addWidget(self.tree, 1)

        batch_row = QHBoxLayout()
        batch_row.addWidget(make_button("勾选当前显示的脚本", on_click=lambda: self._check_visible(True)))
        batch_row.addWidget(make_button("取消勾选当前显示", on_click=lambda: self._check_visible(False)))
        batch_row.addWidget(make_button("仅勾选当前类别", "", on_click=self._check_category))
        batch_row.addWidget(make_button("清空所有勾选", on_click=self._uncheck_all))
        batch_row.addStretch(1)
        lay.addLayout(batch_row)

        bottom = QHBoxLayout()
        self.count_label = QLabel("")
        self.count_label.setProperty("kind", "muted")
        bottom.addWidget(self.count_label)
        bottom.addStretch(1)
        cancel_btn = make_button("取消", on_click=self.reject)
        ok_btn = make_button("确定并填入脚本参数", "primary", on_click=self.accept)
        bottom.addWidget(cancel_btn)
        bottom.addWidget(ok_btn)
        lay.addLayout(bottom)
        self._refresh_count()

    def _update_extra_label(self) -> None:
        txt = "、".join(self.extra_tokens) if self.extra_tokens else "无"
        self.extra_label.setText(f"保留的非具体脚本项（类别名/通配符等，执行时同样传给 --script）：{txt}")

    def _clear_extra(self) -> None:
        self.extra_tokens = []
        self._update_extra_label()
        self._refresh_count()

    def _on_item_changed(self, item: QTreeWidgetItem, col: int) -> None:
        if col != 0:
            return
        sid = item.data(1, Qt.ItemDataRole.UserRole)
        if item.checkState(0) == Qt.CheckState.Checked:
            self.checked_ids.add(sid)
        else:
            self.checked_ids.discard(sid)
        self._refresh_count()

    def _apply_filter(self) -> None:
        q = self.search_edit.text().strip().lower()
        cat = self.cat_combo.currentData() or ""
        rmode = self.risk_combo.currentData()
        for item, s in zip(self._items, self.catalog):
            show = True
            if q and q not in s.id.lower():
                show = False
            if cat and cat not in s.categories:
                show = False
            cats = set(s.categories)
            if rmode == "low" and (cats & RISKY_SCRIPT_CATEGORIES or cats & CAUTION_SCRIPT_CATEGORIES):
                show = False
            if rmode == "risk" and not (cats & RISKY_SCRIPT_CATEGORIES or cats & CAUTION_SCRIPT_CATEGORIES):
                show = False
            item.setHidden(not show)

    def _check_visible(self, check: bool) -> None:
        self.tree.blockSignals(True)
        for item in self._items:
            if not item.isHidden():
                item.setCheckState(0, Qt.CheckState.Checked if check else Qt.CheckState.Unchecked)
        self.tree.blockSignals(False)
        for item in self._items:
            sid = item.data(1, Qt.ItemDataRole.UserRole)
            if item.checkState(0) == Qt.CheckState.Checked:
                self.checked_ids.add(sid)
            else:
                self.checked_ids.discard(sid)
        self._refresh_count()

    def _check_category(self) -> None:
        cat = self.cat_combo.currentData()
        if not cat:
            QMessageBox.information(self, "请选择类别", "请先在上方类别下拉框中选择一个类别（如 safe、discovery、http 类等）。")
            return
        if cat in RISKY_SCRIPT_CATEGORIES:
            box = QMessageBox(self)
            box.setWindowTitle("高风险脚本类别")
            box.setIcon(QMessageBox.Icon.Warning)
            box.setText(f"类别 {cat} 属于高风险类别")
            box.setInformativeText("该类别下的脚本可能执行口令爆破、拒绝服务测试或漏洞利用触发。请确认仅在自己拥有或明确授权的目标上使用。")
            box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
            box.setDefaultButton(QMessageBox.StandardButton.Cancel)
            if box.exec() != QMessageBox.StandardButton.Yes:
                return
        # 只勾选匹配该类别的项，不清掉其他已选项
        self.tree.blockSignals(True)
        added = 0
        for item, s in zip(self._items, self.catalog):
            if cat in s.categories and not item.isHidden():
                item.setCheckState(0, Qt.CheckState.Checked)
                added += 1
        self.tree.blockSignals(False)
        for item in self._items:
            if item.checkState(0) == Qt.CheckState.Checked:
                self.checked_ids.add(item.data(1, Qt.ItemDataRole.UserRole))
        self._refresh_count()
        _ = added

    def _uncheck_all(self) -> None:
        self.tree.blockSignals(True)
        for item in self._items:
            item.setCheckState(0, Qt.CheckState.Unchecked)
        self.tree.blockSignals(False)
        self.checked_ids.clear()
        self.extra_tokens = []
        self._update_extra_label()
        self._refresh_count()

    def _refresh_count(self) -> None:
        high = 0
        for sid in self.checked_ids:
            s = self.by_id.get(sid)
            if s and set(s.categories) & RISKY_SCRIPT_CATEGORIES:
                high += 1
        msg = f"已选 {len(self.checked_ids)} 个具体脚本 + {len(self.extra_tokens)} 个类别/通配符项"
        if high:
            msg += f"  |  其中 {high} 个属于高风险类别！"
        self.count_label.setText(msg)
        self.count_label.setStyleSheet("color: #f87171; font-weight: 700;" if high else "color: #9db4d4;")

    def selected_text(self) -> str:
        tokens = list(dict.fromkeys(self.extra_tokens))
        tokens.extend(sorted(self.checked_ids))
        return ",".join(tokens)
