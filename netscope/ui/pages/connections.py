from __future__ import annotations

import ipaddress
import time

from PySide6.QtGui import QColor
from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import QComboBox, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QSpinBox

from ...models import ConnectionInfo, InterfaceInfo
from ...reports import export_connections
from ...utils import format_bytes, format_rate, ip_sort_key, is_admin, is_local_or_private_ip
from ..base_page import BasePage
from ..i18n_qt import original_item_text, original_text
from ..widgets import Card, DataTable, Pill, make_button, make_check


def _ip_sort(value: str):
    return ip_sort_key(value)


class ConnectionsPage(BasePage):
    page_title = "连接与接口"
    page_subtitle = "实时 TCP/UDP 连接与进程归属、网卡地址、网关与 DNS、链路吞吐"

    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, parent)
        self._busy = False
        self.ifaces: list[InterfaceInfo] = []
        self.all_conns: list[ConnectionInfo] = []
        self.filtered: list[ConnectionInfo] = []
        self._shown_iface_rows: list[InterfaceInfo] = []

        timer_row = QHBoxLayout()
        self.pill_total = Pill("共 0 条连接", "info")
        self.pill_tcp = Pill("TCP 0", "muted")
        self.pill_listen = Pill("监听 0", "ok")
        self.pill_est = Pill("已建立 0", "ok")
        for p in (self.pill_total, self.pill_tcp, self.pill_listen, self.pill_est):
            timer_row.addWidget(p)
        timer_row.addStretch(1)
        self.auto_cb = make_check("自动刷新", True)
        self.interval_spin = QSpinBox()
        self.interval_spin.setRange(1, 60)
        self.interval_spin.setValue(max(1, int(ctx.settings.get("refresh_interval_ms", 3000)) // 1000))
        self.interval_spin.setSuffix(" 秒")
        timer_row.addWidget(self.auto_cb)
        timer_row.addWidget(self.interval_spin)
        timer_row.addWidget(make_button("立即刷新", "", "refresh", self.refresh))
        self.root.addLayout(timer_row)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.interval_spin.valueChanged.connect(lambda _: self.timer.setInterval(self.interval_spin.value() * 1000))
        self.timer.setInterval(self.interval_spin.value() * 1000)

        # 网卡接口卡片
        iface_card = Card("网络接口与链路信息", "双击网卡行可按该网卡 IPv4 筛选下方连接")
        self.iface_filter_active = make_check("仅看启用接口", False)
        self.iface_filter_active.toggled.connect(lambda _: self._render_ifaces())
        iface_card.add_header_widget(self.iface_filter_active)
        iface_card.add_header_widget(make_button("刷新网卡配置", icon_name="refresh", on_click=self.refresh_force_config))
        self.iface_table = DataTable(
            ["接口名称", "状态", "IPv4 地址", "网关", "DNS 服务器", "MAC 地址", "链路速率", "类型"],
            multi=False,
            stretch_last=False,
        )
        self.iface_table.set_default_widths([165, 62, 135, 105, 175, 130, 125, 66])
        self.iface_table.setMaximumHeight(205)
        self.iface_table.doubleClicked.connect(self._filter_by_iface)
        iface_card.body.addWidget(self.iface_table)
        self.root.addWidget(iface_card)

        # 连接列表卡片
        conn_card = Card("活动网络连接", "进程归属来自本机进程表；普通权限下部分系统/其他用户进程信息可能受限")
        filters1 = QHBoxLayout()
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("搜索 IP、端口、进程名、PID…")
        self.search_edit.textChanged.connect(self._apply_filters)
        filters1.addWidget(self.search_edit, 2)

        self.proto_combo = QComboBox()
        self.proto_combo.addItems(["全部协议", "TCP", "UDP"])
        self.proto_combo.currentTextChanged.connect(self._apply_filters)
        filters1.addWidget(self.proto_combo)

        self.status_combo = QComboBox()
        self.status_combo.addItem("全部状态")
        self.status_combo.currentTextChanged.connect(self._apply_filters)
        filters1.addWidget(self.status_combo)

        self.proc_combo = QComboBox()
        self.proc_combo.setMinimumWidth(160)
        self.proc_combo.addItem("全部进程")
        self.proc_combo.currentTextChanged.connect(self._apply_filters)
        filters1.addWidget(self.proc_combo)

        self.listen_only_cb = make_check("仅监听", False)
        self.listen_only_cb.toggled.connect(self._apply_filters)
        self.remote_only_cb = make_check("仅远程外部地址", False, "远程地址非本机回环、非公网保留地址（常用于看外连）")
        self.remote_only_cb.toggled.connect(self._apply_filters)
        filters1.addWidget(self.listen_only_cb)
        filters1.addWidget(self.remote_only_cb)
        conn_card.body.addLayout(filters1)

        filters2 = QHBoxLayout()
        self.lbl_perm_hint = QLabel("" if is_admin() else "提示：当前为标准用户权限，若需完整查看所有系统服务的进程归属，可使用右上角“管理员运行”。")
        self.lbl_perm_hint.setProperty("kind", "muted")
        filters2.addWidget(self.lbl_perm_hint, 1)
        self.count_label = QLabel("显示 0 条")
        self.count_label.setProperty("kind", "muted")
        filters2.addWidget(self.count_label)
        filters2.addWidget(make_button("清除筛选", on_click=self.clear_filters))
        filters2.addWidget(make_button("导出 CSV", icon_name="export", on_click=lambda: self._export("csv")))
        filters2.addWidget(make_button("导出 JSON", icon_name="export", on_click=lambda: self._export("json")))
        conn_card.body.addLayout(filters2)

        self.table = DataTable(["协议", "状态", "本地 IP", "本地端口", "远程 IP", "远程端口", "进程名", "PID"], multi=True, stretch_last=False)
        self.table.set_default_widths([55, 105, 135, 80, 135, 80, 170, 68])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.itemSelectionChanged.connect(self._update_detail_label)
        self.table.add_extra_action("对远程地址运行 Ping", lambda rows: self._remote_action(rows, "ping"))
        self.table.add_extra_action("对远程地址路由追踪 (Tracert)", lambda rows: self._remote_action(rows, "tracert"))
        self.table.add_extra_action("测试远程端口 TCP 连通性", self._remote_tcp_test)
        self.table.add_extra_action("按进程名筛选此连接", self._filter_by_selected_process)
        conn_card.body.addWidget(self.table, 1)
        self.detail_label = QLabel("选中一行查看详情，或右键进行快捷网络诊断。")
        self.detail_label.setProperty("kind", "muted")
        from PySide6.QtCore import Qt

        self.detail_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        conn_card.body.addWidget(self.detail_label)
        self.root.addWidget(conn_card, 1)

        QTimer.singleShot(80, self.refresh)

    def on_show(self) -> None:
        self.timer.start()
        self.refresh()

    def on_hide(self) -> None:
        self.timer.stop()

    def clear_filters(self) -> None:
        for w in (self.search_edit, self.proto_combo, self.status_combo, self.proc_combo):
            w.blockSignals(True)
        self.search_edit.clear()
        self.proto_combo.setCurrentIndex(0)
        self.status_combo.setCurrentIndex(0)
        self.proc_combo.setCurrentIndex(0)
        for w in (self.search_edit, self.proto_combo, self.status_combo, self.proc_combo):
            w.blockSignals(False)
        self.listen_only_cb.setChecked(False)
        self.remote_only_cb.setChecked(False)
        self._apply_filters()

    def refresh_force_config(self) -> None:
        self.ctx.inventory._ipconfig_cache = (0, [])
        self.ctx.inventory._routes_cache = (0, [])
        self.refresh()

    def refresh(self) -> None:
        if self._busy:
            return
        self._busy = True

        def work(_p, _c):
            inv = self.ctx.inventory
            ifaces = inv.get_interfaces()
            conns = inv.get_connections()
            summary = inv.connection_summary(conns)
            return ifaces, conns, summary

        def done(res) -> None:
            self._busy = False
            self.ifaces, self.all_conns, summary = res
            self._render_ifaces()
            self.pill_total.set_tone("info", f"共 {summary['total']} 条")
            self.pill_tcp.set_tone("muted", f"TCP {summary['tcp']} / UDP {summary['udp']}")
            self.pill_listen.set_tone("ok", f"监听 {summary['listen']}")
            self.pill_est.set_tone("ok", f"已建立 {summary['established']}")
            self._sync_combos()
            self._apply_filters()

        self.run_task(work, on_result=done, on_error=lambda _m: setattr(self, "_busy", False))

    def _render_ifaces(self) -> None:
        only_up = self.iface_filter_active.isChecked()
        items = [i for i in self.ifaces if (i.is_up and i.ipv4) or not only_up]
        self._shown_iface_rows = items
        rows = []
        for i in items:
            status_text = "已连接" if i.is_up else "断开"
            kind = "虚拟" if i.is_virtual else "物理/系统"
            rows.append(
                [
                    i.name,
                    status_text,
                    ", ".join(i.ipv4) or "—",
                    i.gateway or "—",
                    ", ".join(i.dns[:3]) or "—",
                    i.mac or "—",
                    f"↓{format_rate(i.down_rate)} ↑{format_rate(i.up_rate)}",
                    kind,
                ]
            )
        self.iface_table.set_rows(rows, preserve_selection_col=None)

    def _filter_by_iface(self, index) -> None:
        row = index.row()
        if 0 <= row < len(self._shown_iface_rows):
            iface = self._shown_iface_rows[row]
            ip = next((x for x in iface.ipv4 if not x.startswith("127.")), iface.ipv4[0] if iface.ipv4 else "")
            if ip:
                self.search_edit.setText(ip)
                self.ctx.log_message.emit(f"已按接口本地 IP 过滤：{iface.name} ({ip})")

    def _sync_combos(self) -> None:
        statuses = sorted({c.status for c in self.all_conns if c.status})
        cur_st = original_text(self.status_combo)
        st_items = ["全部状态"] + statuses
        # 用中文原文比较项集合，避免英文界面下翻译后的显示文本导致每次刷新都重建下拉框
        cur_items = [original_item_text(self.status_combo, i) for i in range(self.status_combo.count())]
        if cur_items != st_items:
            self.status_combo.blockSignals(True)
            self.status_combo.clear()
            self.status_combo.addItems(st_items)
            self.status_combo.setCurrentText(cur_st if cur_st in st_items else "全部状态")
            self.status_combo.blockSignals(False)

        procs = sorted({c.process_name for c in self.all_conns if c.process_name}, key=str.lower)
        cur_pr = original_text(self.proc_combo)
        pr_items = ["全部进程"] + procs
        cur_procs = [original_item_text(self.proc_combo, i) for i in range(self.proc_combo.count())]
        if cur_procs != pr_items:
            self.proc_combo.blockSignals(True)
            self.proc_combo.clear()
            self.proc_combo.addItems(pr_items)
            self.proc_combo.setCurrentText(cur_pr if cur_pr in pr_items else "全部进程")
            self.proc_combo.blockSignals(False)

    def _apply_filters(self) -> None:
        q = self.search_edit.text().strip().lower()
        # 读取下拉框的中文原文做过滤，英文界面下也能正确匹配
        proto = original_text(self.proto_combo)
        status = original_text(self.status_combo)
        proc = original_text(self.proc_combo)
        only_listen = self.listen_only_cb.isChecked()
        only_remote = self.remote_only_cb.isChecked()

        out: list[ConnectionInfo] = []
        for c in self.all_conns:
            if proto != "全部协议" and c.protocol != proto:
                continue
            if status != "全部状态" and c.status != status:
                continue
            if proc != "全部进程" and (c.process_name or "") != proc:
                continue
            if only_listen and c.status != "LISTEN":
                continue
            if only_remote:
                if not c.remote_ip or c.remote_ip.startswith(("127.", "::1")):
                    continue
            hay = f"{c.protocol} {c.status} {c.local_ip} {c.local_port} {c.remote_ip} {c.remote_port} {c.process_name} {c.pid or ''} {c.process_path}".lower()
            if q and q not in hay:
                continue
            out.append(c)
        self.filtered = out
        self.count_label.setText(f"显示 {len(out)} / {len(self.all_conns)} 条")

        rows = []
        conn_by_key: dict[tuple, ConnectionInfo] = {}
        for c in out:
            ukey = (c.protocol, c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.pid or 0)
            conn_by_key[ukey] = c
            rows.append(
                [
                    (c.protocol, ukey),
                    c.status,
                    (c.local_ip or "—", _ip_sort(c.local_ip or "")),
                    int(c.local_port),
                    (c.remote_ip or "—", _ip_sort(c.remote_ip or "")),
                    int(c.remote_port),
                    c.process_name or ("System/内核" if c.pid in (None, 0, 4) else ""),
                    int(c.pid or 0),
                ]
            )
        self.table.set_rows(rows, preserve_selection_col=0)
        # 状态颜色编码（按可视行 key 匹配，排序后也不错位）
        for r in range(self.table.rowCount()):
            col0 = self.table.item(r, 0)
            key = col0.data(Qt.ItemDataRole.UserRole) if col0 else None
            c = conn_by_key.get(key) if isinstance(key, tuple) else None
            if not c:
                continue
            st_item = self.table.item(r, 1)
            if st_item:
                color = {
                    "ESTABLISHED": "#4ade80",
                    "LISTEN": "#6fd0ff",
                    "TIME_WAIT": "#fbbf24",
                    "CLOSE_WAIT": "#fb923c",
                    "SYN_SENT": "#f472b6",
                    "UDP": "#a5b4fc",
                }.get(c.status, "#cbd5e1")
                st_item.setForeground(QColor(color))

    def _selected_conns(self) -> list[ConnectionInfo]:
        by_key = {(c.protocol, c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.pid or 0): c for c in self.filtered}
        result = []
        for r in self.table.selected_row_indices():
            c0 = self.table.item(r, 0)
            key = c0.data(Qt.ItemDataRole.UserRole) if c0 else None
            if key in by_key:
                result.append(by_key[key])
        return result

    def _update_detail_label(self) -> None:
        sel = self._selected_conns()
        if not sel:
            return
        c = sel[0]
        extra = f"进程路径：{c.process_path}" if c.process_path else "进程路径：不可访问或未提供"
        self.detail_label.setText(f"{c.protocol} {c.local_ip}:{c.local_port} -> {c.remote_ip or '*'}:{c.remote_port} | {extra}")

    def _filter_by_selected_process(self, rows: list[int]) -> None:
        if rows and 0 <= rows[0] < len(self.filtered):
            pname = self.filtered[rows[0]].process_name
            if pname:
                self.proc_combo.setCurrentText(pname)

    def _remote_action(self, rows: list[int], tool: str) -> None:
        for r in rows:
            if 0 <= r < len(self.filtered):
                rip = self.filtered[r].remote_ip
                if rip and rip not in ("0.0.0.0", "::", "127.0.0.1"):
                    values = {"target": rip, "count": 4, "timeout_ms": 1000, "size": 0, "ttl": 0, "resolve": False, "forever": False} if tool == "ping" else {"target": rip, "max_hops": 30, "timeout_ms": 1000, "no_dns": True, "ipv6": ":" in rip}
                    self.ctx.cli_requested.emit(tool, values, True)
                    return
        self.ctx.log_message.emit("所选连接没有可用的远程单播 IP。")

    def _remote_tcp_test(self, rows: list[int]) -> None:
        for r in rows:
            if 0 <= r < len(self.filtered):
                c = self.filtered[r]
                target = c.remote_ip if c.remote_ip not in ("", "0.0.0.0", "::") else c.local_ip
                port = c.remote_port or c.local_port
                if target and 1 <= port <= 65535:
                    self.ctx.cli_requested.emit("tcp_test", {"target": target, "port": port, "skip_ping": True}, True)
                    return

    def _export(self, fmt: str) -> None:
        suffix = "csv" if fmt == "csv" else "json"
        path, _ = QFileDialog.getSaveFileName(self, "导出连接列表", f"connections_{time.strftime('%Y%m%d_%H%M%S')}.{suffix}", f"{fmt.upper()} (*.{suffix})")
        if path:
            items = list(self.filtered)  # 不可变快照，后台导出期间连接刷新不污染本次导出
            self.run_export_async(
                lambda: export_connections(items, path, fmt),
                label="导出连接列表",
                on_success=lambda out: self.ctx.log_message.emit(f"已导出 {len(items)} 条连接到：{out}"),
            )
