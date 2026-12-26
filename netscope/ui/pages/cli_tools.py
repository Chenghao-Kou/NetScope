from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Any

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QSplitter,
    QVBoxLayout,
    QWidget,
)
from PySide6.QtCore import Qt

from ...cli_catalog import TOOL_MAP, TOOL_SPECS, build_cli_command, format_command_display
from ...utils import format_duration
from ..base_page import BasePage, safe_running
from ...i18n import tr as _tr
from ..i18n_qt import original_text
from ..widgets import Card, ConsoleWidget, Pill, make_button, make_check

ENABLE_RULES = {
    "ping": {"count": lambda v: not v.get("forever")},
    "arp": {"iface": lambda v: "显示" in str(v.get("action", ""))},
    "route": {k: (lambda v: "添加" in str(v.get("action", ""))) for k in ("dest", "mask", "gateway", "metric")},
    "nbtstat": {
        "target": lambda v: "-A" in str(v.get("mode", "")),
        "interval": lambda v: "(-s)" in str(v.get("mode", "")),
    },
    "ipconfig": {"adapter": lambda v: "显示" in str(v.get("action", ""))},
}


class CliToolsPage(BasePage):
    page_title = "命令行工具箱"
    page_subtitle = "常用网络命令参数化表单 · 实时预览 · 实时输出流 · 随时终止 · 执行历史"

    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, parent)
        self.current_tool_id = TOOL_SPECS[0].id
        self.field_widgets: dict[str, QWidget] = {}
        self.proc = None
        self._history: list[dict[str, Any]] = []
        self._history_guard = False
        self._run_started = 0.0
        # 用户是否主动点过运行：未主动运行前参数未填完整只显示“待输入目标”，不弹黄色警告框吓人
        self._user_attempted_run = False

        self.ui_timer = QTimer(self)
        self.ui_timer.setInterval(500)
        self.ui_timer.timeout.connect(self._tick_elapsed)

        split = QSplitter(Qt.Orientation.Horizontal)
        self.root.addWidget(split, 1)

        # 左侧工具列表
        tool_card = Card("网络工具")
        self.tool_list = QListWidget()
        short_names = {
            "ping": "Ping · 连通测试",
            "tracert": "Tracert · 路由追踪",
            "pathping": "Pathping · 丢包诊断",
            "nslookup": "Nslookup · DNS 查询",
            "curl": "Curl · HTTP/HTTPS",
            "tcp_test": "TCP 端口连接测试",
            "ipconfig": "Ipconfig · 网卡配置",
            "arp": "ARP · 地址解析表",
            "netstat": "Netstat · 连接统计",
            "route": "Route · 路由表",
            "nbtstat": "Nbtstat · NetBIOS",
            "getmac": "Getmac · MAC 地址",
        }
        for spec in TOOL_SPECS:
            item = QListWidgetItem(short_names.get(spec.id, spec.name))
            item.setData(Qt.ItemDataRole.UserRole, spec.id)
            item.setToolTip(spec.name + "\n" + spec.description)
            self.tool_list.addItem(item)
        self.tool_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.tool_list.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.tool_list.setCurrentRow(0)
        self.tool_list.currentItemChanged.connect(self._on_tool_item_changed)
        tool_card.body.addWidget(self.tool_list, 1)
        split.addWidget(tool_card)

        # 中间参数表单
        form_card = Card()
        form_card.setMinimumWidth(375)
        self.tool_name_label = QLabel("")
        self.tool_name_label.setProperty("kind", "cardTitle")
        self.tool_name_label.setStyleSheet("font-size: 15px;")
        form_card.body.addWidget(self.tool_name_label)
        self.tool_desc_label = QLabel("")
        self.tool_desc_label.setProperty("kind", "muted")
        self.tool_desc_label.setWordWrap(True)
        form_card.body.addWidget(self.tool_desc_label)

        form_wrap = QWidget()
        self.form_layout = QFormLayout(form_wrap)
        self.form_layout.setContentsMargins(0, 4, 0, 4)
        self.form_layout.setSpacing(8)
        self.form_layout.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.form_layout.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form_card.body.addWidget(form_wrap)

        self.risk_pill = Pill("只读安全", "ok")
        form_card.body.addWidget(self.risk_pill, 0, Qt.AlignmentFlag.AlignLeft)
        self.cmd_preview = QLineEdit()
        self.cmd_preview.setReadOnly(True)
        self.cmd_preview.setProperty("mono", True)
        form_card.body.addWidget(self.cmd_preview)

        self.warn_label = QLabel("")
        self.warn_label.setWordWrap(True)
        self.warn_label.setProperty("kind", "muted")
        form_card.body.addWidget(self.warn_label)

        btn_grid = QHBoxLayout()
        self.run_btn = make_button("运行命令", "primary", "play", self.start_run)
        self.stop_btn = make_button("停止", "danger", "stop", self.stop_run)
        self.stop_btn.setEnabled(False)
        btn_grid.addWidget(self.run_btn, 2)
        btn_grid.addWidget(self.stop_btn, 1)
        form_card.body.addLayout(btn_grid)

        side_row = QHBoxLayout()
        side_row.addWidget(make_button("复制命令", "ghost", "copy", self._copy_cmd))
        side_row.addWidget(make_button("填入网关", "ghost", on_click=self._fill_gateway))
        side_row.addStretch(1)
        form_card.body.addLayout(side_row)

        form_card.body.addWidget(QLabel("本次会话命令历史（选择后回填到表单）："))
        self.history_combo = QComboBox()
        self.history_combo.addItem("暂无执行记录", None)
        self.history_combo.currentIndexChanged.connect(self._on_history_selected)
        form_card.body.addWidget(self.history_combo)
        form_card.body.addStretch(1)
        split.addWidget(form_card)

        # 右侧实时终端
        console_card = Card()
        self.state_pill = Pill("空闲", "muted")
        self.elapsed_label = QLabel("就绪")
        self.elapsed_label.setProperty("kind", "muted")
        console_card.add_header_widget(self.state_pill)
        console_card.add_header_widget(self.elapsed_label)

        self.console = ConsoleWidget("命令输出")
        console_card.body.addWidget(self.console, 1)
        self.run_info_label = QLabel("")
        self.run_info_label.setProperty("kind", "muted")
        console_card.body.addWidget(self.run_info_label)
        split.addWidget(console_card)

        split.setSizes([210, 395, 780])
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 0)
        split.setStretchFactor(2, 1)

        # 首次打开默认给目标类工具预填默认网关，使命令预览立即可读可用（用户可随时修改）。
        # allow_wait=False：主线程读后台缓存不等待；网关未就绪时先加载空表单，后台识别完成后经 env_probe_changed 自动补填。
        primary = self.ctx.inventory.primary_interface(self.ctx.inventory.get_interfaces(allow_wait=False))
        gw_default = primary.gateway if primary and primary.gateway else ""
        self._gw_autofilled = not gw_default
        self._load_tool_form(self.current_tool_id, overrides={"target": gw_default} if gw_default else None)
        self.ctx.env_probe_changed.connect(self._fill_gateway_when_ready)

    def _fill_gateway_when_ready(self) -> None:
        """本机网关后台识别完成后，若用户尚未改动目标字段则自动预填（仅对已含 target 字段的工具生效）。"""

        if not self._gw_autofilled or self.current_tool_id != TOOL_SPECS[0].id:
            return
        primary = self.ctx.inventory.primary_interface(self.ctx.inventory.get_interfaces(allow_wait=False))
        gw = primary.gateway if primary and primary.gateway else ""
        if not gw:
            return
        self._gw_autofilled = False
        if "target" in self.field_widgets and not self._collect_values().get("target"):
            self._set_field_value("target", gw)
            self._on_form_changed()

    # ---------------- 表单管理 ----------------
    def _on_tool_item_changed(self, item: QListWidgetItem | None) -> None:
        if item is None:
            return
        tid = item.data(Qt.ItemDataRole.UserRole)
        if tid and tid != self.current_tool_id:
            self._load_tool_form(tid)

    def _load_tool_form(self, tool_id: str, overrides: dict[str, Any] | None = None) -> None:
        spec = TOOL_MAP.get(tool_id)
        if not spec:
            return
        self.current_tool_id = tool_id

        # 同步左侧选中状态
        for i in range(self.tool_list.count()):
            it = self.tool_list.item(i)
            if it.data(Qt.ItemDataRole.UserRole) == tool_id:
                if self.tool_list.currentRow() != i:
                    self.tool_list.blockSignals(True)
                    self.tool_list.setCurrentRow(i)
                    self.tool_list.blockSignals(False)
                break

        self._user_attempted_run = False
        self.tool_name_label.setText(spec.name)
        self.tool_desc_label.setText(spec.description)
        while self.form_layout.rowCount() > 0:
            self.form_layout.removeRow(0)
        self.field_widgets.clear()

        for f in spec.fields:
            val = overrides[f.key] if overrides and f.key in overrides else f.default
            if f.kind == "text":
                w = QLineEdit(str(val or ""))
                if f.placeholder:
                    w.setPlaceholderText(f.placeholder)
                w.textChanged.connect(self._on_form_changed)
            elif f.kind == "int":
                w = QSpinBox()
                w.setRange(-1000, 1000000)
                w.setValue(int(val or 0))
                w.valueChanged.connect(self._on_form_changed)
            elif f.kind == "check":
                w = make_check("", bool(val))
                w.toggled.connect(self._on_form_changed)
            elif f.kind == "combo":
                w = QComboBox()
                w.addItems(f.choices)
                w.setCurrentText(str(val))
                w.currentTextChanged.connect(self._on_form_changed)
            else:
                continue
            self.field_widgets[f.key] = w
            # 标签固定宽度单行省略（不折行成两半），完整说明放悬浮提示，保持表单网格整齐
            label = QLabel()
            label.setFixedWidth(122)
            label.setWordWrap(False)
            label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            label.setStyleSheet("color: #b6c6de; font-size: 12px;")
            label.setToolTip((f.help + "\n" if f.help else "") + f.label)
            label.setText(label.fontMetrics().elidedText(_tr(f.label), Qt.TextElideMode.ElideRight, 118))
            self.form_layout.addRow(label, w)

        self._on_form_changed()

    def _collect_values(self) -> dict[str, Any]:
        values: dict[str, Any] = {}
        for key, w in self.field_widgets.items():
            if isinstance(w, QLineEdit):
                values[key] = w.text()
            elif isinstance(w, QSpinBox):
                values[key] = w.value()
            else:
                # QCheckBox 或 QComboBox
                if hasattr(w, "isChecked"):
                    values[key] = bool(w.isChecked())
                elif isinstance(w, QComboBox):
                    # 后端命令构建按中文原文匹配选项（如“显示完整配置 (/all)”），英文界面下也要取原文
                    values[key] = original_text(w)
        return values

    def _set_field_value(self, key: str, val: Any) -> None:
        w = self.field_widgets.get(key)
        if w is None:
            return
        w.blockSignals(True)
        if isinstance(w, QLineEdit):
            w.setText(str(val))
        elif isinstance(w, QSpinBox):
            w.setValue(int(val))
        elif isinstance(w, QComboBox):
            w.setCurrentText(str(val))
        elif hasattr(w, "setChecked"):
            w.setChecked(bool(val))
        w.blockSignals(False)

    def _on_form_changed(self, *_args) -> None:
        values = self._collect_values()
        rules = ENABLE_RULES.get(self.current_tool_id, {})
        for key, pred in rules.items():
            w = self.field_widgets.get(key)
            if w is not None:
                try:
                    w.setEnabled(bool(pred(values)))
                except Exception:
                    pass

        try:
            cmd = build_cli_command(self.current_tool_id, values, self.ctx.nmap_path)
            self.cmd_preview.setText(format_command_display(cmd.args))
            if cmd.risk == "disruptive" or cmd.requires_confirmation:
                self.risk_pill.set_tone("danger", "修改网络状态 · 需确认")
            elif cmd.risk == "active":
                self.risk_pill.set_tone("info", "主动网络探测")
            else:
                self.risk_pill.set_tone("ok", "本机只读 / 安全")
            notes = list(cmd.warnings)
            if cmd.note:
                notes.append(cmd.note)
            self.warn_label.setText("\n".join(notes))
            self.warn_label.setVisible(bool(notes))
        except ValueError as exc:
            self.cmd_preview.setText(f"[待填写] {exc}")
            if self._user_attempted_run:
                self.risk_pill.set_tone("warn", "参数待检查")
                self.warn_label.setText(str(exc))
                self.warn_label.setVisible(True)
            else:
                self.risk_pill.set_tone("muted", "待填写目标")
                self.warn_label.setText("")
                self.warn_label.setVisible(False)

    def _copy_cmd(self) -> None:
        from PySide6.QtWidgets import QApplication

        QApplication.clipboard().setText(self.cmd_preview.text())
        self.ctx.log_message.emit("已复制命令到剪贴板。")

    def _fill_gateway(self) -> None:
        primary = self.ctx.inventory.primary_interface(self.ctx.inventory.get_interfaces(allow_wait=False))
        gw = primary.gateway if primary and primary.gateway else "192.168.1.1"
        self._gw_autofilled = False
        if "target" in self.field_widgets:
            self._set_field_value("target", gw)
        elif "url" in self.field_widgets:
            self._set_field_value("url", f"http://{gw}/")
        self._on_form_changed()

    # ---------------- 执行控制 ----------------
    def start_run(self) -> None:
        if safe_running(self.proc):
            QMessageBox.information(self, "命令运行中", "当前已有命令正在运行，请先停止或等待完成。")
            return
        self._user_attempted_run = True
        values = self._collect_values()
        try:
            cmd = build_cli_command(self.current_tool_id, values, self.ctx.nmap_path)
        except ValueError as exc:
            QMessageBox.warning(self, "参数错误", str(exc))
            return

        args = list(cmd.args)
        exe = args[0]
        resolved = shutil.which(exe)
        if not resolved and exe.lower() == "curl.exe":
            candidate = Path(r"C:\Windows\System32\curl.exe")
            if candidate.is_file():
                resolved = str(candidate)
        if resolved:
            args[0] = resolved
        elif not Path(exe).is_file():
            QMessageBox.warning(self, "程序不存在", f"找不到可执行程序：{exe}（请检查系统 PATH）。")
            return

        if cmd.requires_confirmation:
            if not self.ctx.confirm_risk(self, "确认执行网络状态变更操作", cmd.warnings or ["该命令会改变本机网络配置，请确认继续。"], confirm_text="我确认执行该变更"):
                return
        if cmd.risk == "active":
            if not self.ctx.require_authorization(self):
                return

        display_cmd = format_command_display(cmd.args)
        self._history.insert(0, {"tool_id": self.current_tool_id, "values": values, "cmd": display_cmd, "time": time.strftime("%H:%M:%S")})
        self._history = self._history[:30]
        self._refresh_history_combo()

        self.console.clear()
        self.console.append_line("$ " + display_cmd)
        for w in cmd.warnings:
            self.console.append_line("[注意] " + w)
        if cmd.note:
            self.console.append_line("[提示] " + cmd.note)
        self.console.append_line("-" * 68)

        self._run_started = time.perf_counter()
        self.run_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.state_pill.set_tone("info", "运行中")
        self.run_info_label.setText(f"工具：{TOOL_MAP[self.current_tool_id].name}")
        self.ui_timer.start()

        self.proc = self.run_process(
            args,
            on_line=lambda line: self.console.append_line(line),
            on_finished=self._on_finished,
            on_failed=self._on_failed,
        )

    def stop_run(self) -> None:
        if self.proc is not None and safe_running(self.proc):
            try:
                self.proc.cancel()
            except RuntimeError:
                pass
            self.state_pill.set_tone("warn", "正在停止")

    def _tick_elapsed(self) -> None:
        el = time.perf_counter() - self._run_started
        self.elapsed_label.setText(f"已运行 {format_duration(el)} ({el:.0f}s)")

    def _on_finished(self, code: int, elapsed: float, cancelled: bool) -> None:
        self.ui_timer.stop()
        self.run_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.proc = None
        self.console.append_line("-" * 68)
        self.console.append_line(f"[NetScope] 退出码: {code} | 耗时: {elapsed:.2f}s" + (" | 已手动停止" if cancelled else ""))
        if cancelled:
            self.state_pill.set_tone("warn", "已停止")
        elif code == 0:
            self.state_pill.set_tone("ok", f"成功 (code 0) · {elapsed:.1f}s")
        else:
            self.state_pill.set_tone("warn", f"退出码 {code} · {elapsed:.1f}s")
        self.elapsed_label.setText(f"完成于 {time.strftime('%H:%M:%S')}")

    def _on_failed(self, msg: str) -> None:
        self.console.append_line(f"[NetScope] 启动失败：{msg}")
        self.state_pill.set_tone("danger", "启动失败")

    def _refresh_history_combo(self) -> None:
        self._history_guard = True
        self.history_combo.clear()
        for item in self._history:
            self.history_combo.addItem(f"{item['time']}  {item['cmd'][:60]}", item)
        if not self._history:
            self.history_combo.addItem("暂无执行记录", None)
        self._history_guard = False

    def _on_history_selected(self, index: int) -> None:
        if self._history_guard or index < 0:
            return
        item = self.history_combo.itemData(index)
        if isinstance(item, dict):
            self.load_and_run(item["tool_id"], item["values"], auto_run=False)

    # ---------------- 外部调用入口 ----------------
    def load_and_run(self, tool_id: str, values: dict[str, Any], auto_run: bool = True) -> None:
        if tool_id not in TOOL_MAP:
            return
        self._load_tool_form(tool_id, values)
        if auto_run:
            QTimer.singleShot(110, self.start_run)
