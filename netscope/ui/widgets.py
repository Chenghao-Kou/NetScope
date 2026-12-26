"""界面通用复合控件与工厂函数。

包含：
- 按钮 / 复选框工厂（统一三级按钮体系：primary / 默认次级 / ghost 弱辅助）；
- Card、StatCard、Pill 等基础容器（遵循低边框、数字近白、颜色只给状态语义的规范）；
- CollapsibleSection 高级参数折叠面板、EngineCard 引擎选择+进度一体卡；
- DataTable（保留选中与排序、防递归比较器）、TrafficChart、StateBreakdown、ConsoleWidget。
"""

from __future__ import annotations

import math
from collections import deque
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QTextCharFormat,
    QTextCursor,
)
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..i18n import tr
from .theme import ACCENT, AMBER, GREEN, MUTED, RED


def repolish(widget: QWidget) -> None:
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.update()


def make_button(text: str, kind: str = "", icon_name: str = "", on_click: Callable | None = None) -> QPushButton:
    """创建统一风格按钮。

    参数:
        text: 按钮文字。
        kind: "" 普通次级按钮（默认）；"primary" 页面唯一主按钮；"ghost" 弱辅助按钮（导出/复制等）；"danger" 停止或破坏性操作。
        icon_name: icons.py 中的矢量图标名。
        on_click: 可选点击回调。

    注意: 图标颜色与三级按钮语义一致（ghost 灰蓝、次级浅灰白、primary 纯白），避免满屏荧光青图标抢焦点。
    """
    from .icons import icon

    btn = QPushButton(text)
    if kind:
        btn.setProperty("kind", kind)
    if icon_name:
        color_map = {
            "primary": "#ffffff",
            "ghost": "#94a3b8",
            "danger": "#fca5a5",
        }
        color = color_map.get(kind, "#cbd5e1")
        btn.setIcon(icon(icon_name, color))
    if on_click is not None:
        btn.clicked.connect(on_click)
    return btn


class Pill(QLabel):
    def __init__(self, text: str = "", tone: str = "info", parent=None) -> None:
        super().__init__(text, parent)
        self.setProperty("kind", "pill")
        self.set_tone(tone)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)

    def set_tone(self, tone: str, text: str | None = None) -> None:
        self.setProperty("tone", tone)
        if text is not None:
            self.setText(text)
        repolish(self)


class StatCard(QFrame):
    """关键指标卡片。数值默认使用近白色（#f1f5f9）保持克制，仅在告警语义下用 set_value_color 变色。"""

    def __init__(self, title: str, accent: str = "", icon_name: str = "", parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        # 兼容旧调用：若外部显式传入非默认颜色且不是主蓝，仅在需要时通过 set_value_color 开启告警色
        self._default_value_color = "#f1f5f9"
        self.accent = accent
        self.setMinimumHeight(88)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(15, 11, 15, 11)
        layout.setSpacing(3)

        top = QHBoxLayout()
        top.setSpacing(7)
        if icon_name:
            from .icons import icon

            lbl_icon = QLabel()
            lbl_icon.setPixmap(icon(icon_name, "#7c8ea8").pixmap(17, 17))
            top.addWidget(lbl_icon)
        t = QLabel(title)
        t.setProperty("kind", "muted")
        top.addWidget(t)
        top.addStretch(1)
        layout.addLayout(top)

        self.value_label = QLabel("0")
        self.value_label.setStyleSheet(f"font-size: 26px; font-weight: 700; color: {self._default_value_color};")
        layout.addWidget(self.value_label)

        self.sub_label = QLabel("—")
        self.sub_label.setProperty("kind", "muted")
        self.sub_label.setStyleSheet("font-size: 11px;")
        self.sub_label.setWordWrap(True)
        layout.addWidget(self.sub_label)

    def set_value(self, value: Any, sub: str | None = None) -> None:
        """更新主数值与底部副说明。"""

        self.value_label.setText(str(value))
        if sub is not None:
            self.sub_label.setText(sub)

    def set_value_color(self, color: str | None = None) -> None:
        """设置数值颜色；传 None 恢复默认近白色（用于告警解除后复位）。"""

        c = color or self._default_value_color
        self.value_label.setStyleSheet(f"font-size: 26px; font-weight: 700; color: {c};")


class Card(QFrame):
    def __init__(self, title: str = "", subtitle: str = "", parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(14, 12, 14, 13)
        self.body.setSpacing(9)
        self.header_layout = QHBoxLayout()
        self.header_layout.setSpacing(8)
        self.title_label = QLabel(title)
        self.title_label.setProperty("kind", "cardTitle")
        if title:
            self.header_layout.addWidget(self.title_label)
        if subtitle:
            sub = QLabel(subtitle)
            sub.setProperty("kind", "muted")
            self.header_layout.addWidget(sub)
        self.header_layout.addStretch(1)
        if title or subtitle:
            self.body.addLayout(self.header_layout)

    def add_header_widget(self, w: QWidget) -> None:
        self.header_layout.addWidget(w)


class NumericItem(QTableWidgetItem):
    def __lt__(self, other: QTableWidgetItem) -> bool:
        # 切勿调用 super().__lt__：PySide6 中会重入本 override 并导致 std::sort C 栈溢出
        a = self.data(Qt.ItemDataRole.UserRole)
        b = other.data(Qt.ItemDataRole.UserRole)
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            return float(a) < float(b)
        if isinstance(a, tuple) and isinstance(b, tuple):
            try:
                return a < b
            except TypeError:
                pass
        sa = "" if a is None else str(a)
        sb = "" if b is None else str(b)
        return sa.casefold() < sb.casefold()


class DataTable(QTableWidget):
    extra_action_triggered = Signal(int, int)  # action index, row

    def __init__(self, headers: Sequence[str], multi: bool = True, stretch_last: bool = True, parent=None) -> None:
        super().__init__(0, len(headers), parent)
        self.setHorizontalHeaderLabels(list(headers))
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(31)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection if multi else QTableWidget.SelectionMode.SingleSelection)
        self.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.setSortingEnabled(True)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._show_context_menu)
        self._extra_actions: list[tuple[str, Callable[[list[int]], None]]] = []
        self._last_headers_signature = list(headers)
        header = self.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(stretch_last)

    def set_default_widths(self, widths: Sequence[int]) -> None:
        for idx, w in enumerate(widths):
            if idx < self.columnCount():
                self.setColumnWidth(idx, int(w))

    def set_rows(self, rows: Sequence[Sequence[Any]], preserve_selection_col: int | None = 0) -> None:
        selected_keys: set[Any] = set()
        if preserve_selection_col is not None:
            sel_rows = sorted({i.row() for i in self.selectedIndexes()})
            for r in sel_rows:
                it = self.item(r, preserve_selection_col)
                if it is not None:
                    selected_keys.add(it.data(Qt.ItemDataRole.UserRole))

        header = self.horizontalHeader()
        sort_col = header.sortIndicatorSection()
        sort_order = header.sortIndicatorOrder()
        had_sort = sort_col >= 0 and sort_col < self.columnCount()

        sm = self.selectionModel()
        sm.blockSignals(True)
        self.setSortingEnabled(False)
        self.setUpdatesEnabled(False)
        self.clearContents()
        self.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c in range(self.columnCount()):
                val = row[c] if c < len(row) else ""
                if isinstance(val, tuple) and len(val) == 2:
                    text, sort_key = str(val[0]), val[1]
                else:
                    text = "" if val is None else str(val)
                    sort_key = val if isinstance(val, (int, float)) else text
                if isinstance(sort_key, int) and (sort_key >= 2**62 or sort_key <= -(2**62)):
                    sort_key = str(sort_key)
                item = NumericItem(text)
                item.setData(Qt.ItemDataRole.UserRole, sort_key)
                item.setToolTip(text)
                self.setItem(r, c, item)
        self.setUpdatesEnabled(True)
        self.setSortingEnabled(True)
        if had_sort:
            self.sortItems(sort_col, sort_order)

        sm.clearSelection()
        if selected_keys:
            flags = self.selectionModel().SelectionFlag.Select | self.selectionModel().SelectionFlag.Rows
            for r in range(self.rowCount()):
                it = self.item(r, preserve_selection_col)
                if it is not None and it.data(Qt.ItemDataRole.UserRole) in selected_keys:
                    sm.select(self.model().index(r, 0), flags)
        sm.blockSignals(False)

    def selected_row_indices(self) -> list[int]:
        return sorted({i.row() for i in self.selectedIndexes()})

    def add_extra_action(self, label: str, handler: Callable[[list[int]], None]) -> None:
        self._extra_actions.append((label, handler))

    def _show_context_menu(self, pos) -> None:
        menu = QMenu(self)
        act_copy_cell = menu.addAction("复制单元格")
        act_copy_row = menu.addAction("复制选中行 (制表符分隔)")
        menu.addSeparator()
        extra_pairs: list = []
        for label, handler in self._extra_actions:
            extra_pairs.append((menu.addAction(label), handler))
        menu.addSeparator()
        act_select_all = menu.addAction("全选")
        chosen = menu.exec(self.viewport().mapToGlobal(pos))
        if chosen is None:
            return
        rows = self.selected_row_indices()
        cols = self.selectedIndexes()
        if chosen is act_copy_cell:
            col = cols[0].column() if cols else 0
            item = self.item(rows[0], col) if rows else None
            if item:
                QApplication.clipboard().setText(item.text())
        elif chosen is act_copy_row:
            lines = []
            for r in rows:
                lines.append("\t".join((self.item(r, c).text() if self.item(r, c) else "") for c in range(self.columnCount())))
            QApplication.clipboard().setText("\n".join(lines))
        elif chosen is act_select_all:
            self.selectAll()
        else:
            for act, handler in extra_pairs:
                if act is chosen:
                    handler(rows)
                    break


class TrafficChart(QWidget):
    def __init__(self, max_points: int = 90, parent=None) -> None:
        super().__init__(parent)
        self.samples: deque[tuple[float, float]] = deque(maxlen=max_points)
        self.setMinimumHeight(180)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def add_sample(self, up_bps: float, down_bps: float) -> None:
        self.samples.append((max(0.0, up_bps), max(0.0, down_bps)))
        self.update()

    @staticmethod
    def _fmt(v: float) -> str:
        for unit in ("B/s", "KB/s", "MB/s", "GB/s"):
            if v < 1024 or unit == "GB/s":
                return f"{v:.0f} {unit}" if unit == "B/s" else f"{v:.1f} {unit}"
            v /= 1024
        return f"{v:.1f} GB/s"

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = self.rect().adjusted(2, 2, -2, -2)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#0b1423"))
        p.drawRoundedRect(rect, 8, 8)

        # 图例（色块 + 文本）：下行主蓝、上行柔和紫灰，刻度退到灰蓝
        down_color = QColor("#3b82f6")
        up_color = QColor("#a78bfa")
        p.fillRect(QRectF(16, 18, 8, 8), down_color)
        p.setPen(QColor("#b6c6de"))
        p.drawText(QRectF(29, 10, 60, 22), tr("下行"), Qt.AlignmentFlag.AlignVCenter)
        p.fillRect(QRectF(82, 18, 8, 8), up_color)
        p.drawText(QRectF(95, 10, 60, 22), tr("上行"), Qt.AlignmentFlag.AlignVCenter)

        left, top, right, bottom = 68, 38, rect.width() - 16, rect.height() - 28
        w = max(10, right - left)
        h = max(10, bottom - top)
        max_val = max([50 * 1024] + [max(u, d) for u, d in self.samples])
        # 向上取整到易读刻度
        magnitude = 10 ** max(0, int(math.log10(max(max_val, 1))) - 1)
        scale_max = math.ceil(max_val / magnitude) * magnitude

        p.setPen(QPen(QColor(148, 163, 184, 22), 1))
        for i in range(4):
            y = top + h * i / 3
            p.drawLine(QPointF(left, y), QPointF(right, y))
            val = scale_max * (3 - i) / 3
            p.setPen(QColor("#64748b"))
            p.drawText(QRectF(2, y - 9, 62, 18), self._fmt(val), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            p.setPen(QPen(QColor(148, 163, 184, 22), 1))

        data = list(self.samples)
        if len(data) >= 2:
            step = w / max(1, self.samples.maxlen - 1)
            offset = self.samples.maxlen - len(data)
            for idx, color in ((0, down_color), (1, up_color)):
                pts = []
                for i, pair in enumerate(data):
                    x = left + (offset + i) * step
                    y = bottom - (min(pair[idx], scale_max) / scale_max) * h
                    pts.append(QPointF(x, y))
                grad = QLinearGradient(0, top, 0, bottom)
                grad.setColorAt(0, QColor(color.red(), color.green(), color.blue(), 70))
                grad.setColorAt(1, QColor(color.red(), color.green(), color.blue(), 4))
                path_area = QPainterPath(pts[0])
                for pt in pts[1:]:
                    path_area.lineTo(pt)
                path_area.lineTo(QPointF(pts[-1].x(), bottom))
                path_area.lineTo(QPointF(pts[0].x(), bottom))
                path_area.closeSubpath()
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QBrush(grad))
                p.drawPath(path_area)

                path_line = QPainterPath(pts[0])
                for pt in pts[1:]:
                    path_line.lineTo(pt)
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.setPen(QPen(color, 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
                p.drawPath(path_line)
        else:
            p.setPen(QColor("#6f86a8"))
            p.drawText(QRectF(left, top, w, h), tr("正在采样实时网卡流量…"), Qt.AlignmentFlag.AlignCenter)
        p.end()


class StateBreakdown(QWidget):
    # 状态分布用低饱和蓝灰色阶，不再彩虹色争抢注意力
    PALETTE = ["#3b82f6", "#60a5fa", "#818cf8", "#64748b", "#94a3b8", "#475569", "#cbd5e1"]

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.items: list[tuple[str, int]] = []
        self.setMinimumHeight(190)

    def set_data(self, mapping: dict[str, int]) -> None:
        self.items = sorted(mapping.items(), key=lambda kv: kv[1], reverse=True)[:7]
        self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        if not self.items:
            p.setPen(QColor(MUTED))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, tr("暂无状态分布数据"))
            p.end()
            return
        total = max(1, sum(v for _, v in self.items))
        row_h = min(28, max(20, (self.height() - 8) // max(1, len(self.items))))
        y = 4
        for idx, (name, value) in enumerate(self.items):
            color = QColor(self.PALETTE[idx % len(self.PALETTE)])
            p.setPen(QColor("#cfe0f5"))
            p.drawText(QRectF(6, y, 110, row_h), name, Qt.AlignmentFlag.AlignVCenter)
            bar_x, bar_w = 118, max(30, self.width() - 188)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(34, 52, 82, 150))
            p.drawRoundedRect(QRectF(bar_x, y + row_h * 0.28, bar_w, row_h * 0.44), 3, 3)
            ratio = value / max(1, max(v for _, v in self.items))
            p.setBrush(color)
            p.drawRoundedRect(QRectF(bar_x, y + row_h * 0.28, max(4, bar_w * ratio), row_h * 0.44), 3, 3)
            p.setPen(QColor("#9eb4d3"))
            p.drawText(QRectF(bar_x + bar_w + 8, y, 58, row_h), f"{value}", Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight)
            y += row_h
        _ = total
        p.end()


class ConsoleWidget(QWidget):
    def __init__(self, title: str = "", parent=None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        bar = QHBoxLayout()
        if title:
            lbl = QLabel(title)
            lbl.setProperty("kind", "cardTitle")
            bar.addWidget(lbl)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("在输出中查找…")
        self.search_edit.setMaximumWidth(230)
        self.search_edit.textChanged.connect(self._highlight)
        bar.addWidget(self.search_edit)

        # 终端工具栏属于辅助操作，统一使用 ghost 弱按钮，避免一排描边/高亮按钮抢焦点
        btn_clear = make_button("清空", "ghost", on_click=self.clear)
        btn_copy = make_button("复制全部", "ghost", on_click=self.copy_all)
        btn_save = make_button("保存", "ghost", "export", self.save_to_file)
        for b in (btn_clear, btn_copy, btn_save):
            bar.addWidget(b)
        layout.addLayout(bar)

        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.text.setProperty("mono", True)
        self.text.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.text.setMaximumBlockCount(15000)
        font = QFont("Consolas", 10)
        font.setStyleHint(QFont.StyleHint.Monospace)
        self.text.setFont(font)
        layout.addWidget(self.text, 1)

        # 主线程防输出洪峰设计（v1.2.1）：
        # CLI / 外部工具可能每秒推送成百上千行输出，若每行 emit 信号都立即 insertText 并全文重高亮，
        # 主线程会陷入 O(N^2) 的 QTextDocument 重排。这里内置 60ms 聚合缓冲 + 150ms 搜索高亮防抖。
        self._line_buffer: list[str] = []
        self._buf_timer = QTimer(self)
        self._buf_timer.setSingleShot(True)
        self._buf_timer.setInterval(60)
        self._buf_timer.timeout.connect(self._flush_buffer)
        self._hl_timer = QTimer(self)
        self._hl_timer.setSingleShot(True)
        self._hl_timer.setInterval(150)
        self._hl_timer.timeout.connect(self._highlight)
        # 用户手动在搜索框输入时走防抖，不再每次按键立即扫全文
        self.search_edit.textChanged.disconnect(self._highlight)
        self.search_edit.textChanged.connect(self._hl_timer.start)

    def append_line(self, line: str) -> None:
        """追加单行到缓冲（60ms 合并渲染），不在调用现场立即触发文本框重绘。"""

        self._line_buffer.append(line)
        if not self._buf_timer.isActive():
            self._buf_timer.start()

    def _flush_buffer(self) -> None:
        if not self._line_buffer:
            return
        batch = self._line_buffer[:]
        self._line_buffer.clear()
        self._append_lines_now(batch)

    def append_lines(self, lines: list[str]) -> None:
        """立即批量写入文本（供已自带批处理的上层调用），先冲刷零散缓冲保持顺序。"""

        merged = (self._line_buffer + list(lines)) if self._line_buffer else list(lines)
        self._line_buffer.clear()
        if merged:
            self._append_lines_now(merged)

    def _append_lines_now(self, lines: list[str]) -> None:
        if not lines:
            return
        # 极端洪峰保护：单批超过 3000 行时中间截断，只保留首尾，避免瞬间几万行插值卡死文档排版
        if len(lines) > 3000:
            dropped = len(lines) - 2000
            lines = lines[:1000] + [f"…[NetScope] 短时间内输出过多，已省略中间 {dropped} 行以防界面卡顿…"] + lines[-1000:]
        cursor = QTextCursor(self.text.document())
        cursor.movePosition(QTextCursor.MoveOperation.End)
        # beginEditBlock/endEditBlock 把整批插入合并为一次文档编辑事务，Qt 只重排一次
        cursor.beginEditBlock()
        base_fmt = QTextCharFormat()
        base_fmt.setForeground(QColor("#d5e2f5"))
        for line in lines:
            fmt = QTextCharFormat(base_fmt)
            low = line.lower()
            if line.startswith("$ ") or line.startswith("> "):
                fmt.setForeground(QColor("#67d5ff"))
            elif any(k in low for k in ("error", "failed", "失败", "错误", "cannot", "unable to")):
                fmt.setForeground(QColor("#f87171"))
            elif any(k in low for k in ("warning", "warn", "警告")):
                fmt.setForeground(QColor("#fbbf24"))
            elif "discovered open port" in low or " open " in low and ("/tcp" in low or "/udp" in low):
                fmt.setForeground(QColor("#4ade80"))
            elif "open|" in low:
                fmt.setForeground(QColor("#fbbf24"))
            cursor.insertText(line + "\n", fmt)
        cursor.endEditBlock()
        sb = self.text.verticalScrollBar()
        sb.setValue(sb.maximum())
        self._schedule_highlight()

    def _schedule_highlight(self) -> None:
        """仅在搜索框非空时延迟高亮（空搜索直接清空高亮，O(1)）。"""

        if self.search_edit.text().strip():
            if not self._hl_timer.isActive():
                self._hl_timer.start()
        elif self.text.extraSelections():
            self.text.setExtraSelections([])

    def append_block(self, text: str) -> None:
        self.append_lines(text.splitlines())

    def clear(self) -> None:
        self._line_buffer.clear()
        self._buf_timer.stop()
        self.text.clear()

    def to_plain_text(self) -> str:
        self._flush_buffer()
        return self.text.toPlainText()

    def copy_all(self) -> None:
        self._flush_buffer()
        QApplication.clipboard().setText(self.text.toPlainText())

    def save_to_file(self, default_name: str = "output.txt") -> str:
        path, _ = QFileDialog.getSaveFileName(self, "保存终端输出", default_name, "文本文件 (*.txt);;日志文件 (*.log)")
        if path:
            Path(path).write_text(self.text.toPlainText(), encoding="utf-8-sig")
            return path
        return ""

    def _highlight(self) -> None:
        q = self.search_edit.text().strip()
        selections = []
        if q:
            doc = self.text.document()
            cursor = doc.find(q, 0)
            count = 0
            while not cursor.isNull() and count < 800:
                sel = QPlainTextEdit.ExtraSelection()
                fmt = QTextCharFormat()
                fmt.setBackground(QColor(76, 195, 255, 90))
                fmt.setForeground(QColor("#ffffff"))
                sel.format = fmt
                sel.cursor = cursor
                selections.append(sel)
                cursor = doc.find(q, cursor.selectionEnd())
                count += 1
        self.text.setExtraSelections(selections)


class CollapsibleSection(QWidget):
    """高级参数折叠面板：默认收起时用一行标题+摘要表达当前策略，展开后显示详细参数。

    用途：避免把二三十个复选框和微调 SpinBox 全摊在第一屏，挤压真正的结果区。
    """

    def __init__(self, title: str, summary: str = "", expanded: bool = False, parent=None) -> None:
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self._title = title
        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(8)

        self.toggle_btn = QPushButton()
        self.toggle_btn.setObjectName("SectionToggle")
        self.toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_btn.setFlat(True)
        self.toggle_btn.clicked.connect(self._on_clicked)
        header_row.addWidget(self.toggle_btn, 0)

        self.summary_label = QLabel(summary)
        self.summary_label.setProperty("kind", "muted")
        self.summary_label.setStyleSheet("font-size: 11px; font-weight: 400;")
        self.summary_label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.summary_label.setWordWrap(True)
        # 让摘要 label 的空白区域也可点击展开
        self.summary_label.mousePressEvent = lambda _ev: self.toggle()  # type: ignore[method-assign]
        self.summary_label.setCursor(Qt.CursorShape.PointingHandCursor)
        header_row.addWidget(self.summary_label, 1)
        root.addLayout(header_row)

        self.content = QWidget()
        self.content_layout = QVBoxLayout(self.content)
        self.content_layout.setContentsMargins(4, 6, 4, 8)
        self.content_layout.setSpacing(8)
        root.addWidget(self.content)

        self._expanded = bool(expanded)
        self._sync_view()

    def _on_clicked(self) -> None:
        self.toggle()

    def toggle(self) -> None:
        """翻转展开/收起状态。"""

        self.set_expanded(not self._expanded)

    def set_expanded(self, expanded: bool) -> None:
        self._expanded = bool(expanded)
        self._sync_view()

    def is_expanded(self) -> bool:
        return self._expanded

    def set_summary(self, text: str) -> None:
        """更新右侧一行摘要说明（如当前选中的配置策略）。"""

        self.summary_label.setText(text)

    def add_widget(self, w: QWidget) -> None:
        self.content_layout.addWidget(w)

    def add_layout(self, lay) -> None:
        self.content_layout.addLayout(lay)

    def _sync_view(self) -> None:
        arrow = "▾" if self._expanded else "▸"
        # 标题是动态拼接（箭头 + 文本），整串不进词典，因此显式翻译标题部分
        self.toggle_btn.setText(f"{arrow}  {tr(self._title)}")
        self.content.setVisible(self._expanded)
        self.summary_label.setVisible(not self._expanded)


class EngineCard(QFrame):
    """引擎选择与运行进度一体化卡片（替代“上面一组复选框 + 下面一组状态卡”两套重复 UI）。

    设计说明：
    - 内部持有真实 QCheckBox（调用方传入并持有引用），保证 isChecked/setChecked/toggled 契约完全不变；
    - 点击卡片空白区域也可切换勾选（子说明 label 设 WA_TransparentForMouseEvents 穿透鼠标事件）；
    - 状态三元组属性 status_pill / progress_bar / msg_label 直接暴露给页面，兼容现有 (box, pill, bar, msg) 解包。
    """

    def __init__(self, checkbox: QCheckBox, title: str, desc: str, parent=None) -> None:
        super().__init__(parent)
        self.checkbox = checkbox
        self.setObjectName("EngineCard")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(102)

        # 复选框本身只显示短名称，避免长标签在卡片里挤压换行
        self.checkbox.setText(title)
        self.checkbox.setStyleSheet("font-weight: 600; font-size: 12px;")

        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 7, 10, 8)
        lay.setSpacing(5)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(4)
        top.addWidget(self.checkbox, 0)
        top.addStretch(1)
        self.status_pill = Pill("就绪" if checkbox.isChecked() else "未启用", "info" if checkbox.isChecked() else "muted")
        self.status_pill.setStyleSheet("padding: 0px 6px; font-size: 10px;")
        top.addWidget(self.status_pill, 0)
        lay.addLayout(top)

        self.desc_label = QLabel(desc)
        self.desc_label.setProperty("kind", "muted")
        self.desc_label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.desc_label.setStyleSheet("font-size: 11px; color: #94a3b8;")
        lay.addWidget(self.desc_label)

        bottom = QHBoxLayout()
        bottom.setContentsMargins(0, 0, 0, 0)
        bottom.setSpacing(6)
        self.progress_bar = QProgressBar()
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(4)
        self.progress_bar.setMaximumHeight(4)
        self.progress_bar.setMinimumHeight(4)
        # 无边框细线进度条：避免小高度下 QSS 边框看起来像粗黑条
        self.progress_bar.setStyleSheet(
            "QProgressBar { background-color: rgba(148,163,184,0.14); border: none; border-radius: 2px; }"
            "QProgressBar::chunk { background-color: #3b82f6; border-radius: 2px; }"
        )
        self.progress_bar.setValue(0)
        self.progress_bar.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        bottom.addWidget(self.progress_bar, 2)

        self.msg_label = QLabel("待命" if checkbox.isChecked() else "—")
        self.msg_label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.msg_label.setStyleSheet("font-size: 10px; color: #7c8ea8;")
        bottom.addWidget(self.msg_label, 3)
        lay.addLayout(bottom)

        self._sync_checked_style(checkbox.isChecked())
        self.checkbox.toggled.connect(self._sync_checked_style)
        self.checkbox.toggled.connect(self._on_toggled_default_text)

    def _on_toggled_default_text(self, checked: bool) -> None:
        # 非运行态切换勾选时给出直观的就绪/未启用提示；运行中状态由 engine 事件回调覆盖
        if self.progress_bar.value() == 0:
            self.status_pill.set_tone("info" if checked else "muted", "就绪" if checked else "未启用")
            self.msg_label.setText("待命" if checked else "—")

    def _sync_checked_style(self, checked: bool) -> None:
        self.setProperty("checked", "true" if checked else "false")
        repolish(self)
        self.desc_label.setStyleSheet(f"font-size: 11px; color: {'#b6c6de' if checked else '#64748b'};")

    def mousePressEvent(self, event) -> None:  # noqa: N802
        # 点击卡片非交互区域时切换复选框；点在复选框上由 Qt 自己处理，不重复触发
        if event.button() == Qt.MouseButton.LeftButton and self.checkbox.isEnabled():
            self.checkbox.toggle()
            event.accept()
            return
        super().mousePressEvent(event)


def choose_save_path(parent: QWidget, suggested_name: str, filter_str: str) -> str:
    path, _ = QFileDialog.getSaveFileName(parent, "导出文件", suggested_name, filter_str)
    return path or ""


def kv_row(layout: QHBoxLayout, key: str, value: str, key_width: int = 92) -> QLabel:
    k = QLabel(key)
    k.setFixedWidth(key_width)
    k.setProperty("kind", "muted")
    v = QLabel(value)
    v.setWordWrap(True)
    v.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    layout.addWidget(k)
    layout.addWidget(v, 1)
    return v


def make_check(text: str, checked: bool = False, tooltip: str = "") -> QCheckBox:
    cb = QCheckBox(text)
    cb.setChecked(checked)
    if tooltip:
        cb.setToolTip(tooltip)
    return cb


def relaunch_admin_flow(parent: QWidget) -> None:
    from PySide6.QtWidgets import QMessageBox

    from ..utils import is_admin, relaunch_as_admin

    if is_admin():
        QMessageBox.information(parent, "当前已是管理员", "当前进程已经拥有管理员权限，无需重启。")
        return
    ok = QMessageBox.question(
        parent,
        "以管理员权限重启",
        "将请求 Windows UAC 提升权限并重新启动 NetScope。\n\n"
        "管理员权限可启用更完整的系统连接归属、Nmap SYN/ACK 扫描和 -O 精确操作系统识别。\n\n"
        "当前窗口在确认新实例启动后会自动关闭。是否继续？",
    )
    if ok != QMessageBox.StandardButton.Yes:
        return
    success = relaunch_as_admin()
    if success:
        app = QApplication.instance()
        if app is not None:
            app.quit()
    else:
        QMessageBox.warning(parent, "未能提升权限", "UAC 请求被取消或系统策略阻止了提权。你可以右键 exe 选择“以管理员身份运行”。")
