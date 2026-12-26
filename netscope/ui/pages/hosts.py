from __future__ import annotations

import ipaddress
import time
import webbrowser
from pathlib import Path

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QColor, QGuiApplication
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QToolButton,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ...discovery import DiscoveryOptions, discover_network
from ...models import HostInfo
from ...ports import SERVICE_DB
from ...i18n import tr as _tr
from ...utils import format_duration, ip_sort_key, is_local_or_private_ip, is_locally_administered_mac, parse_targets
from ..base_page import BasePage
from ..i18n_qt import original_list_item_text, original_text
from ..widgets import Card, CollapsibleSection, DataTable, Pill, make_button, make_check


# 下拉框显示文案保持精简（一行放下不截断），元组后三位（mode, port_mode, use_nmap）与后端 DiscoveryOptions 对齐
MODE_CHOICES = [
    ("智能画像（ARP + Top32 端口）", "fast", "top32", True),
    ("快速存活发现（不批量扫端口）", "fast", "none", True),
    ("深度画像（Top100 端口）", "deep", "top100", True),
    ("Nmap -sn 标准存活扫描", "nmap", "top32", True),
    ("纯系统 Ping（不用 Nmap）", "fast", "none", False),
]


def _ip_sort_key(ip: str) -> str:
    return ip_sort_key(ip)


class HostsPage(BasePage):
    page_title = "内网主机发现"
    page_subtitle = "多源主机探测：MAC / 厂商 / 操作系统推断与证据 / 开放端口 / 主机名"

    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, parent)
        self.view_hosts: dict[str, HostInfo] = {ip: h for ip, h in ctx.hosts.items()}
        self.view_list: list[HostInfo] = []
        self.current_ip: str | None = None
        self._detail_sig = None
        self._worker = None
        self._scan_started = 0.0

        self.ui_flush_timer = QTimer(self)
        self.ui_flush_timer.setSingleShot(True)
        self.ui_flush_timer.setInterval(160)
        self.ui_flush_timer.timeout.connect(self._refresh_table)

        self.elapsed_timer = QTimer(self)
        self.elapsed_timer.setInterval(500)
        self.elapsed_timer.timeout.connect(self._tick_elapsed)

        # ---- 扫描配置焦点卡（紧凑一屏，主按钮与结果区直接可见；高级策略折叠收纳） ----
        scope_card = Card()
        scope_card.body.setContentsMargins(14, 11, 14, 9)
        scope_card.body.setSpacing(8)

        top_grid = QHBoxLayout()
        top_grid.setSpacing(16)

        # 左列：本机网段勾选列表（紧凑固定宽度）
        left_scope = QVBoxLayout()
        left_scope.setSpacing(5)
        sub_head = QHBoxLayout()
        sub_lbl = QLabel("本机网段（勾选扫描范围）")
        sub_lbl.setProperty("kind", "sectionLabel")
        sub_head.addWidget(sub_lbl)
        sub_head.addStretch(1)
        btn_ref = make_button("刷新", "ghost", on_click=self._refresh_subnets_async)
        btn_ref.setFixedHeight(23)
        btn_ref.setStyleSheet("padding: 1px 5px; font-size: 11px;")
        btn_def = make_button("默认", "ghost", on_click=self.select_default_subnets)
        btn_def.setFixedHeight(23)
        btn_def.setStyleSheet("padding: 1px 5px; font-size: 11px;")
        btn_def.setToolTip("勾选常用物理网段（自动排除虚拟网卡）")
        sub_head.addWidget(btn_ref)
        sub_head.addWidget(btn_def)
        left_scope.addLayout(sub_head)

        self.subnet_list = QListWidget()
        self.subnet_list.setMinimumHeight(82)
        self.subnet_list.setMaximumHeight(96)
        self.subnet_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.subnet_list.setTextElideMode(Qt.TextElideMode.ElideRight)
        left_scope.addWidget(self.subnet_list)
        self.subnet_list.setFixedWidth(262)
        top_grid.addLayout(left_scope, 0)

        # 右列：自定义目标 + 模式与主操作
        right_scope = QVBoxLayout()
        right_scope.setSpacing(8)

        row_target = QHBoxLayout()
        row_target.setSpacing(8)
        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("自定义目标（可选）：支持 192.168.1.0/24、IP 范围、域名，逗号分隔；留空则扫描左侧勾选网段")
        row_target.addWidget(self.target_edit, 1)

        self.start_btn = make_button("开始扫描内网", "primary", "radar", self.start_scan)
        self.stop_btn = make_button("停止", "danger", "stop", self.stop_scan)
        self.stop_btn.setEnabled(False)
        row_target.addWidget(self.start_btn)
        row_target.addWidget(self.stop_btn)
        right_scope.addLayout(row_target)

        row_mode = QHBoxLayout()
        row_mode.setSpacing(8)
        mode_lbl = QLabel("扫描模式")
        mode_lbl.setProperty("kind", "muted")
        row_mode.addWidget(mode_lbl)
        self.mode_combo = QComboBox()
        for label, mode, port_mode, use_nmap in MODE_CHOICES:
            self.mode_combo.addItem(label, (mode, port_mode, use_nmap))
        self.mode_combo.setCurrentIndex(0)
        row_mode.addWidget(self.mode_combo, 1)

        iface_lbl = QLabel("出口网卡")
        iface_lbl.setProperty("kind", "muted")
        row_mode.addWidget(iface_lbl)
        self.bind_iface_combo = QComboBox()
        self.bind_iface_combo.setMinimumWidth(165)
        self.bind_iface_combo.setMaximumWidth(230)
        row_mode.addWidget(self.bind_iface_combo)

        # 导出收拢为一个带菜单的普通 QPushButton（原生 setMenu 渲染箭头与对齐最稳定）
        export_menu = QMenu(self)
        export_btn = QPushButton("导出")
        export_btn.setFixedWidth(82)
        export_menu.addAction("导出 Excel CSV", lambda: self._export("csv"))
        export_menu.addAction("导出 JSON", lambda: self._export("json"))
        export_menu.addAction("导出 HTML 交互报告", lambda: self._export("html"))
        export_btn.setMenu(export_menu)
        row_mode.addWidget(export_btn)
        right_scope.addLayout(row_mode)
        right_scope.addStretch(1)
        top_grid.addLayout(right_scope, 1)
        scope_card.body.addLayout(top_grid)

        # 进度行：进度条 + 单行摘要 + 阶段胶囊
        progress_row = QHBoxLayout()
        progress_row.setSpacing(8)
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(14)
        progress_row.addWidget(self.progress_bar, 1)
        self.progress_label = QLabel("就绪。建议先确认本机处于目标局域网内。")
        self.progress_label.setProperty("kind", "muted")
        self.progress_label.setStyleSheet("font-size: 11px;")
        self.progress_label.setWordWrap(False)
        progress_row.addWidget(self.progress_label, 2)
        self.pill_scope = Pill("等待扫描", "muted")
        progress_row.addWidget(self.pill_scope)
        scope_card.body.addLayout(progress_row)

        # 高级参数折叠面板：收纳 8 个开关与超时/并发，默认收起
        self.adv_section = CollapsibleSection("高级发现参数", "NetBIOS、反向 DNS、UPnP/SSDP、mDNS 已开启", expanded=False)
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(200, 5000)
        self.timeout_spin.setSingleStep(100)
        self.timeout_spin.setSuffix(" ms")
        self.timeout_spin.setValue(int(ctx.settings.get("host_ping_timeout_ms", 700)))
        self.concurrency_spin = QSpinBox()
        self.concurrency_spin.setRange(8, 256)
        self.concurrency_spin.setValue(64)

        self.nb_cb = make_check("NetBIOS 主机信息", True, "UDP 137 NBSTAT 查询，可获取计算机名、工作组，部分情况下直接返回 MAC")
        self.dns_cb = make_check("反向 DNS 主机名", True)
        self.ssdp_cb = make_check("UPnP/SSDP 组播", True, "发现路由器、智能电视、摄像头等开启 UPnP 的设备及固件 SERVER 字符串")
        self.mdns_cb = make_check("mDNS/Bonjour 组播", True, "发现苹果设备、打印机、Linux Avahi 服务与 .local 主机名")
        self.scapy_cb = make_check("额外 Scapy ARP 补测", False, "默认 Nmap ARP 在 Npcap 下更稳定；此选项额外叠加 Scapy 二层 ARP")
        self.clear_before_cb = make_check("扫描前清空当前列表", False, "只清空本页当前展示列表，不删除情报汇总中心的持久化历史")

        ar1 = QHBoxLayout()
        for label, w in (("Ping 超时", self.timeout_spin), ("Ping 并发", self.concurrency_spin)):
            l = QLabel(label)
            l.setProperty("kind", "muted")
            ar1.addWidget(l)
            ar1.addWidget(w)
        ar1.addSpacing(12)
        ar1.addWidget(self.scapy_cb)
        ar1.addWidget(self.clear_before_cb)
        ar1.addStretch(1)
        self.adv_section.add_layout(ar1)

        ar2 = QHBoxLayout()
        for cb in (self.nb_cb, self.dns_cb, self.ssdp_cb, self.mdns_cb):
            ar2.addWidget(cb)
        ar2.addStretch(1)
        self.clear_btn = make_button("清空当前列表", "ghost", on_click=self._clear_assets)
        ar2.addWidget(self.clear_btn)
        self.adv_section.add_layout(ar2)
        for cb in (self.nb_cb, self.dns_cb, self.ssdp_cb, self.mdns_cb, self.scapy_cb):
            cb.toggled.connect(self._update_adv_summary)
        scope_card.body.addWidget(self.adv_section)
        self.root.addWidget(scope_card)

        # ---- 过滤与主机表 + 详情 ----
        table_card = Card("在线主机资产列表", "单击查看右侧详情；右键支持复制行；双击查看端口页")
        filter_row = QHBoxLayout()
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("搜索 IP、主机名、MAC、厂商、系统或开放端口号…")
        self.search_edit.textChanged.connect(self._refresh_table)
        filter_row.addWidget(self.search_edit, 3)
        self.os_filter = QComboBox()
        self.os_filter.addItems(["全部系统类型", "Windows", "Linux / Unix", "网络设备 / 路由", "打印机", "未知 / 未识别"])
        self.os_filter.currentTextChanged.connect(self._refresh_table)
        filter_row.addWidget(self.os_filter)
        self.only_mac_cb = make_check("有 MAC", False)
        self.only_mac_cb.toggled.connect(self._refresh_table)
        self.only_ports_cb = make_check("有开放端口", False)
        self.only_ports_cb.toggled.connect(self._refresh_table)
        filter_row.addWidget(self.only_mac_cb)
        filter_row.addWidget(self.only_ports_cb)
        self.count_label = QLabel("0 台")
        self.count_label.setProperty("kind", "muted")
        filter_row.addWidget(self.count_label)
        table_card.body.addLayout(filter_row)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.table = DataTable(
            ["IP 地址", "主机名", "MAC 地址", "厂商", "操作系统（推断/实测）", "置信/匹配", "开放端口", "延迟(ms)", "来源"],
            multi=True,
            stretch_last=False,
        )
        # “置信/匹配”与“延迟(ms)”列宽兼顾英文表头（Confidence / Latency）
        self.table.set_default_widths([104, 118, 122, 122, 200, 96, 132, 92, 108])
        self.table.itemSelectionChanged.connect(self._on_table_selection)
        self.table.doubleClicked.connect(lambda _idx: self.detail_tabs.setCurrentIndex(1))
        self.table.add_extra_action("Ping 此主机", lambda rows: self._row_cli_action(rows, "ping"))
        self.table.add_extra_action("Tracert 路由追踪", lambda rows: self._row_cli_action(rows, "tracert"))
        self.table.add_extra_action("Nmap 服务识别 (-sV)", self._row_nmap_service)
        self.table.add_extra_action("复制 IP 列表", self._copy_selected_ips)
        self.table.add_extra_action("在设备分析台中打开", self._row_device_workbench)
        self.table.add_extra_action("多工具漏洞扫描此主机", self._row_vuln_scan)
        self.clear_btn.setToolTip("只清空当前列表视图，不会删除情报汇总中心保存的快照与历史记录")
        splitter.addWidget(self.table)

        # 右侧详情面板
        detail_box = QWidget()
        detail_box.setMinimumWidth(340)
        detail_box.setMaximumWidth(440)
        dlay = QVBoxLayout(detail_box)
        dlay.setContentsMargins(0, 0, 0, 0)
        self.detail_title = QLabel("未选择主机")
        self.detail_title.setProperty("kind", "cardTitle")
        self.detail_sub = QLabel("在左侧表格中选择一台主机查看详情")
        self.detail_sub.setProperty("kind", "muted")
        dlay.addWidget(self.detail_title)
        dlay.addWidget(self.detail_sub)

        self.detail_tabs = QTabWidget()
        # 概览 Tab（可滚动，标签在上值在下，长文本不横向溢出）
        from PySide6.QtWidgets import QScrollArea

        ov_tab = QWidget()
        ov_lay = QVBoxLayout(ov_tab)
        ov_lay.setContentsMargins(2, 2, 2, 2)
        form = QFormLayout()
        form.setContentsMargins(4, 4, 4, 4)
        form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        form.setVerticalSpacing(4)
        self.ov_labels: dict[str, QLabel] = {}
        for key, title in (
            ("ip", "IP 地址"), ("mac", "MAC 地址"), ("vendor", "厂商"), ("hostname", "主机名"),
            ("os", "操作系统"), ("conf", "匹配置信度"), ("type", "设备类型"), ("latency", "延迟 / TTL"),
            ("nb", "NetBIOS/工作组"), ("upnp", "UPnP / mDNS"), ("src", "发现来源"),
        ):
            lbl = QLabel("—")
            lbl.setWordWrap(True)
            lbl.setStyleSheet("padding-bottom: 3px; border-bottom: 1px solid rgba(50,75,115,0.22);")
            lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            key_lbl = QLabel(title)
            key_lbl.setProperty("kind", "muted")
            form.addRow(key_lbl, lbl)
            self.ov_labels[key] = lbl
        ov_lay.addLayout(form)

        actions_grid = QGridLayout()
        actions_grid.setSpacing(6)
        actions = [
            ("端口扫描", "ports", self._act_portscan),
            ("Nmap -sV", "nmap", lambda: self._act_nmap("service", "")),
            ("Nmap 综合画像", "radar", lambda: self._act_nmap("lan_profile", "")),
            ("Nmap -O 识别", "monitor", lambda: self._act_nmap("os", "")),
            ("Ping 测试", "wifi", lambda: self._act_cli_ping()),
            ("路由追踪", "network", lambda: self._act_cli_tracert()),
            ("打开 HTTP", "globe", self._act_http_open),
            ("复制摘要", "copy", self._act_copy_summary),
        ]
        for idx, (text, ic, fn) in enumerate(actions):
            # 详情面板里的 8 个联动操作均为次级动作，统一默认次级样式，不用彩色主按钮抢焦点
            btn = make_button(text, "ghost" if idx >= 4 else "", icon_name=ic, on_click=fn)
            btn.setToolTip(text)
            actions_grid.addWidget(btn, idx // 2, idx % 2)
            actions_grid.setColumnStretch(idx % 2, 1)
        ov_lay.addLayout(actions_grid)
        ov_lay.addStretch(1)
        ov_scroll = QScrollArea()
        ov_scroll.setWidgetResizable(True)
        ov_scroll.setWidget(ov_tab)
        tab_wrapper = QWidget()
        tw_lay = QVBoxLayout(tab_wrapper)
        tw_lay.setContentsMargins(0, 0, 0, 0)
        tw_lay.addWidget(ov_scroll)
        self.detail_tabs.addTab(tab_wrapper, "概览与操作")

        # 端口 Tab
        port_tab = QWidget()
        port_lay = QVBoxLayout(port_tab)
        port_bar = QHBoxLayout()
        self.port_count_label = QLabel("0 个开放端口")
        self.port_count_label.setProperty("kind", "muted")
        port_bar.addWidget(self.port_count_label)
        port_bar.addStretch(1)
        port_bar.addWidget(make_button("Nmap 复核端口服务", icon_name="nmap", on_click=self._act_nmap_selected_ports))
        port_lay.addLayout(port_bar)
        self.port_table = DataTable(["端口", "协议", "状态", "服务", "版本 / Banner"], multi=True, stretch_last=True)
        self.port_table.set_default_widths([58, 48, 58, 90, 180])
        self.port_table.doubleClicked.connect(self._on_port_double)
        port_lay.addWidget(self.port_table, 1)
        self.detail_tabs.addTab(port_tab, "开放端口")

        # 证据 Tab
        ev_tab = QWidget()
        ev_lay = QVBoxLayout(ev_tab)
        self.evidence_text = QPlainTextEdit()
        self.evidence_text.setReadOnly(True)
        self.evidence_text.setProperty("mono", True)
        ev_lay.addWidget(self.evidence_text)
        self.detail_tabs.addTab(ev_tab, "指纹证据")

        dlay.addWidget(self.detail_tabs, 1)
        splitter.addWidget(detail_box)
        splitter.setSizes([1020, 360])
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 0)
        table_card.body.addWidget(splitter, 1)
        self.root.addWidget(table_card, 1)

        ctx.host_streamed.connect(self._on_host_streamed)
        ctx.hosts_bulk_changed.connect(self._on_hosts_bulk)
        ctx.hosts_cleared.connect(self._on_hosts_cleared)
        # 本机路由/ipconfig 后台刷新完成后，若网段列表尚未就绪则自动补填（主线程绝不等待子进程）
        self._subnets_ready = False
        ctx.env_probe_changed.connect(self._on_inventory_refreshed)
        self.load_subnets()

    # ---- 环境与范围 ----
    def load_subnets(self) -> None:
        prev_checked: set[str] = set()
        for i in range(self.subnet_list.count()):
            it = self.subnet_list.item(i)
            if it.checkState() == Qt.CheckState.Checked:
                prev_checked.add(it.data(Qt.ItemDataRole.UserRole))
        had_items = self.subnet_list.count() > 0
        self.subnet_list.clear()
        # allow_wait=False：主线程只读后台缓存；首次尚无缓存时立即返回空并触发后台预热，绝不等 route/ipconfig 子进程
        subnets = self.ctx.inventory.local_subnets(include_virtual=True, allow_wait=False)
        self._subnets_ready = self.ctx.inventory.has_net_context()
        if not subnets:
            # 后台尚未采集完成：显示“识别中”占位；若后台已完成但确实无可用网段，则提示手动填写
            fb_text = "正在后台识别本机网段…" if not self._subnets_ready else "未自动识别到可用网段，请在右侧手动填写目标网段"
            fallback = QListWidgetItem(fb_text)
            fallback.setFlags(Qt.ItemFlag.NoItemFlags)
            self.subnet_list.addItem(fallback)
        for s in subnets:
            tag = " ★" if s["default"] else ("（虚拟）" if s["is_virtual"] else "")
            # 列表项只保留精简主文案，网关/掩码/主机数等完整信息放进悬浮提示，避免超宽横向滚动
            label = f"{s['cidr']} · {s['interface']}{tag}"
            item = QListWidgetItem(label)
            item.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
            item.setCheckState(Qt.CheckState.Checked if (s["cidr"] in prev_checked if had_items else s["default"]) else Qt.CheckState.Unchecked)
            item.setData(Qt.ItemDataRole.UserRole, s["cidr"])
            item.setData(Qt.ItemDataRole.UserRole + 1, s["interface_ip"])
            item.setToolTip(
                f"接口：{s['interface']}\n网段：{s['cidr']}（掩码 {s['netmask']}）\n"
                f"本机 IP：{s['interface_ip']}\n网关：{s['gateway'] or '—'}\n"
                f"可用主机地址约 {s['host_count']} 个\n描述：{s.get('description', '')}"
            )
            self.subnet_list.addItem(item)

        cur_iface = self.bind_iface_combo.currentData()
        self.bind_iface_combo.blockSignals(True)
        self.bind_iface_combo.clear()
        self.bind_iface_combo.addItem("自动（默认出口网卡）", "")
        for s in subnets:
            self.bind_iface_combo.addItem(f"{s['interface']} — {s['interface_ip']} ({s['cidr']})", s["interface_ip"])
        if cur_iface:
            idx = self.bind_iface_combo.findData(cur_iface)
            if idx >= 0:
                self.bind_iface_combo.setCurrentIndex(idx)
        self.bind_iface_combo.blockSignals(False)

    def _on_inventory_refreshed(self) -> None:
        """路由/ipconfig 后台刷新完成回调（主线程）：若网段列表此前是“识别中”占位则自动补填。"""

        if not self._subnets_ready:
            self.load_subnets()

    def _refresh_subnets_async(self) -> None:
        """用户点击“刷新”：后台强制重新采集 route/ipconfig 并重算网段，完成后通过 env_probe_changed 自动补填。"""

        self._subnets_ready = False
        self.load_subnets()  # 先显示“正在后台识别本机网段…”占位
        self.ctx.inventory._routes(force=True, allow_wait=False)
        self.ctx.inventory._ipconfig(force=True, allow_wait=False)

    def select_default_subnets(self) -> None:
        for i in range(self.subnet_list.count()):
            it = self.subnet_list.item(i)
            cidr = it.data(Qt.ItemDataRole.UserRole)
            # 默认勾选带默认网关的 /24 或常见内网非虚拟网段
            it.setCheckState(Qt.CheckState.Checked if cidr and "[虚拟网卡]" not in original_list_item_text(it) else Qt.CheckState.Unchecked)

    def _pick_local_ip(self) -> str:
        chosen = self.bind_iface_combo.currentData()
        if chosen:
            return str(chosen)
        for i in range(self.subnet_list.count()):
            it = self.subnet_list.item(i)
            if it.checkState() == Qt.CheckState.Checked:
                ip = it.data(Qt.ItemDataRole.UserRole + 1)
                if ip:
                    return str(ip)
        primary = self.ctx.inventory.primary_interface(self.ctx.inventory.get_interfaces(allow_wait=False))
        return primary.ipv4[0] if primary and primary.ipv4 else ""

    # ---- 扫描控制 ----
    def start_scan(self) -> None:
        from ...ui.base_page import safe_running

        if safe_running(self._worker):
            return
        targets_text_parts: list[str] = []
        for i in range(self.subnet_list.count()):
            it = self.subnet_list.item(i)
            if it.checkState() == Qt.CheckState.Checked:
                cidr = it.data(Qt.ItemDataRole.UserRole)
                if cidr:
                    targets_text_parts.append(str(cidr))
        custom = self.target_edit.text().strip()
        if custom:
            targets_text_parts.append(custom)
        if not targets_text_parts:
            QMessageBox.information(self, "未选择扫描范围", "请勾选上方至少一个网段，或在自定义目标中输入 IP / 网段。")
            return
        max_hosts = int(self.ctx.settings.get("max_targets", 4096))
        try:
            targets = parse_targets(" ".join(targets_text_parts), max_hosts=max_hosts)
        except ValueError as exc:
            QMessageBox.warning(self, "目标格式错误", str(exc))
            return

        public_like = [t for t in targets[:3000] if _is_ip_literal(t) and not is_local_or_private_ip(t)]
        if public_like:
            if not self.ctx.confirm_risk(self, "公网目标确认", [f"目标列表包含非公网保留段/非公网地址（示例：{', '.join(public_like[:5])}）。请确认你对这些地址拥有扫描授权。"]):
                return
        if len(targets) > 1024:
            if not self.ctx.confirm_risk(self, "大范围扫描确认", [f"本次将探测 {len(targets)} 个目标 IP。建议缩小到具体子网，避免占用过多网络资源。"]):
                return
        if not self.ctx.require_authorization(self):
            return

        mode, port_mode, use_nmap = self.mode_combo.currentData()
        nmap_path = self.ctx.nmap_path
        if use_nmap and not nmap_path:
            self.ctx.log_message.emit("未找到 Nmap，本次自动回退为系统 Ping/TCP Ping 发现。")
            use_nmap = False

        if self.clear_before_cb.isChecked():
            self.ctx.clear_hosts()

        options = DiscoveryOptions(
            mode=mode,
            timeout_ms=self.timeout_spin.value(),
            concurrency=self.concurrency_spin.value(),
            scapy_arp=self.scapy_cb.isChecked(),
            use_nmap_discover=use_nmap,
            netbios=self.nb_cb.isChecked(),
            dns=self.dns_cb.isChecked(),
            ssdp=self.ssdp_cb.isChecked(),
            mdns=self.mdns_cb.isChecked(),
            port_mode=port_mode,
            nmap_path=nmap_path,
            local_ip=self._pick_local_ip(),
        )
        self.progress_bar.setValue(0)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.pill_scope.set_tone("info", f"目标 {len(targets)} 个")
        self._scan_started = time.perf_counter()
        self.elapsed_timer.start()
        self._worker = self.run_task(
            lambda prog, cancel, emit: discover_network(
                targets, options, oui=self.ctx.oui, progress_cb=prog, cancel_event=cancel, on_host=emit
            ),
            on_result=self._on_scan_result,
            on_progress=self._on_progress,
            on_error=self._on_scan_error,
            pass_emitter=True,
            on_event=lambda h: self.ctx.merge_host(h, emit=True),
        )
        self.ctx.log_message.emit(f"开始主机发现：{len(targets)} 个目标，端口模式 {port_mode}。")

    def _on_progress(self, pct: int, msg: str) -> None:
        self.progress_bar.setValue(pct)
        self._set_progress_text(msg)

    def _update_adv_summary(self) -> None:
        """更新折叠面板摘要：让用户不展开也能知道哪些发现协议开着。"""

        names = []
        for cb, short in ((self.nb_cb, "NetBIOS"), (self.dns_cb, "DNS"), (self.ssdp_cb, "SSDP"), (self.mdns_cb, "mDNS")):
            if cb.isChecked():
                names.append(short)
        extra = " + Scapy ARP 补测" if self.scapy_cb.isChecked() else ""
        self.adv_section.set_summary(f"启用：{' / '.join(names) if names else '仅基础 Ping/ARP'}{extra} · 超时 {self.timeout_spin.value()}ms")

    def _set_progress_text(self, text: str) -> None:
        """将多行进度提示压成一行省略文本（完整内容放 tooltip），避免卡片高度跳动。"""

        clean = " ".join(str(text).splitlines()).strip()
        self.progress_label.setToolTip(str(text))
        self._progress_raw_text = clean
        width = max(160, self.progress_label.width())
        # 先翻译再省略：若先按中文长度省略，“…”会把整句切断导致翻译词典命中失败
        QLabel.setText(self.progress_label, self.progress_label.fontMetrics().elidedText(_tr(clean), Qt.TextElideMode.ElideRight, width))

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        if hasattr(self, "_progress_raw_text"):
            self._set_progress_text(self._progress_raw_text)

    def _tick_elapsed(self) -> None:
        if self._worker is not None:
            try:
                self.progress_label.setToolTip(f"已运行 {format_duration(time.perf_counter() - self._scan_started)}")
            except Exception:
                pass

    def stop_scan(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self._set_progress_text("正在请求停止（已发现的结果会保留）…")

    def _on_scan_result(self, res) -> None:
        self.elapsed_timer.stop()
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.progress_bar.setValue(100 if not res.cancelled else self.progress_bar.value())
        self.pill_scope.set_tone("ok" if not res.cancelled else "warn", f"在线 {len(res.hosts)} 台")
        self._set_progress_text(
            f"{'已停止（保留部分结果）' if res.cancelled else '扫描完成'}：发现 {len(res.hosts)} 台在线主机，耗时 {res.elapsed:.1f} 秒。"
            + (f"\n提示：{'；'.join(res.notes[:2])}" if res.notes else "")
        )
        self.ctx.merge_hosts_bulk(res.hosts)
        self._refresh_table()

    def _on_scan_error(self, msg: str) -> None:
        self.elapsed_timer.stop()
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.pill_scope.set_tone("danger", "扫描异常")
        self._set_progress_text(f"扫描异常：{msg}")

    def _clear_assets(self) -> None:
        self.ctx.clear_hosts()
        self._set_progress_text("已清空内存中的主机资产库。")

    # ---- 数据合并与表格 ----
    def _on_host_streamed(self, h: HostInfo) -> None:
        if h.ip in self.view_hosts:
            self.view_hosts[h.ip].merge(h)
        else:
            self.view_hosts[h.ip] = h
        if not self.ui_flush_timer.isActive():
            self.ui_flush_timer.start()

    def _on_hosts_bulk(self) -> None:
        for ip, h in self.ctx.hosts.items():
            if ip in self.view_hosts:
                self.view_hosts[ip].merge(h)
            else:
                self.view_hosts[ip] = h
        self.ui_flush_timer.start()

    def _on_hosts_cleared(self) -> None:
        self.view_hosts.clear()
        self.current_ip = None
        self._detail_sig = None
        self._refresh_table()

    def _matches_os_filter(self, h: HostInfo) -> bool:
        f = original_text(self.os_filter)
        if f == "全部系统类型":
            return True
        text = f"{h.os_name} {h.os_family} {h.device_type}".lower()
        if f == "Windows":
            return "windows" in text or "win" in h.os_family.lower() or "microsoft" in text
        if f == "Linux / Unix":
            return any(k in text for k in ("linux", "ubuntu", "debian", "unix", "darwin", "macos", "openssh"))
        if f == "网络设备 / 路由":
            return any(k in text for k in ("路由", "网络设备", "router", "mikrotik", "openwrt", "网关", "交换机"))
        if f == "打印机":
            return "打印" in text or "printer" in text or "ipp" in text
        return not h.os_name or "证据不足" in h.os_name or "未知" in h.os_name

    def _refresh_table(self) -> None:
        q = self.search_edit.text().strip().lower()
        out: list[HostInfo] = []
        for h in self.view_hosts.values():
            if self.only_mac_cb.isChecked() and not h.mac:
                continue
            if self.only_ports_cb.isChecked() and not h.open_ports():
                continue
            if not self._matches_os_filter(h):
                continue
            open_str = " ".join(str(p.port) for p in h.open_ports())
            hay = f"{h.ip} {h.hostname} {h.mac} {h.vendor} {h.os_name} {h.device_type} {open_str} {' '.join(h.netbios_names)}".lower()
            if q and q not in hay:
                continue
            out.append(h)
        out.sort(key=lambda h: _ip_sort_key(h.ip))
        self.view_list = out
        self.count_label.setText(f"显示 {len(out)} / {len(self.view_hosts)} 台")

        rows = []
        for h in out:
            ops = h.open_ports()
            op_nums = [p.port for p in ops]
            op_text = ", ".join(str(p) for p in op_nums[:14])
            if len(op_nums) > 14:
                op_text += f" (+{len(op_nums) - 14})"
            conf = f"{h.os_accuracy}%" if h.os_accuracy is not None else (f"{h.os_confidence}%" if h.os_confidence else "—")
            rows.append(
                [
                    (h.ip, _ip_sort_key(h.ip)),
                    h.hostname or "—",
                    h.mac or "—",
                    h.vendor or "—",
                    h.os_name or "未知（证据不足）",
                    (conf, h.os_accuracy if h.os_accuracy is not None else h.os_confidence),
                    (op_text or "—", len(ops)),
                    h.latency_ms if h.latency_ms is not None else -1,
                    ", ".join(h.sources[:4]),
                ]
            )
        self.table.set_rows(rows, preserve_selection_col=0)
        host_map = {h.ip: h for h in out}
        for r in range(self.table.rowCount()):
            c0 = self.table.item(r, 0)
            if not c0:
                continue
            h = host_map.get(c0.text())
            if not h:
                continue
            os_item = self.table.item(r, 4)
            if os_item:
                txt = h.os_name.lower()
                color = "#9fb0c9" if ("证据不足" in h.os_name or not h.os_name) else ("#7dd3fc" if "windows" in txt or "win" in h.os_family.lower() else ("#4ade80" if "linux" in txt or "ubuntu" in txt else "#fbbf24"))
                os_item.setForeground(QColor(color))
            lat_item = self.table.item(r, 7)
            if lat_item and h.latency_ms is None:
                lat_item.setText("—")

        # 保持右侧详情同步（只在内容签名变化时重绘）
        target_ip = self.current_ip
        if target_ip not in self.view_hosts and out:
            target_ip = out[0].ip
            self.table.selectRow(0)
        if target_ip:
            self._show_host_detail(target_ip)

    def _on_table_selection(self) -> None:
        rows = self.table.selected_row_indices()
        if rows:
            item = self.table.item(rows[0], 0)
            if item:
                self._show_host_detail(item.text())

    def _show_host_detail(self, ip: str) -> None:
        h = self.view_hosts.get(ip)
        if not h:
            return
        self.current_ip = ip
        sig = (h.ip, h.mac, h.vendor, h.hostname, h.os_name, h.os_accuracy, h.os_confidence, len(h.ports), h.latency_ms, tuple(h.netbios_names), h.upnp_server, len(h.os_evidence), len(h.scripts))
        if sig == self._detail_sig:
            return
        self._detail_sig = sig
        self.detail_title.setText(f"{h.ip}  ·  {h.hostname or '未知主机名'}")
        self.detail_sub.setText(f"状态：在线  |  最后发现：{time.strftime('%H:%M:%S', time.localtime(h.last_seen))}")
        mac_text = h.mac or "未获取"
        if h.mac and is_locally_administered_mac(h.mac):
            mac_text += "（本地管理/随机地址）"
        self.ov_labels["ip"].setText(h.ip)
        self.ov_labels["mac"].setText(mac_text)
        self.ov_labels["vendor"].setText(h.vendor or "—")
        self.ov_labels["hostname"].setText(h.hostname or "—")
        self.ov_labels["os"].setText(h.os_name or "—")
        conf = f"Nmap 指纹匹配度 {h.os_accuracy}%" if h.os_accuracy is not None else (f"启发式置信度约 {h.os_confidence}%" if h.os_confidence else "—")
        self.ov_labels["conf"].setText(conf)
        self.ov_labels["type"].setText(h.device_type or "—")
        self.ov_labels["latency"].setText(f"{h.latency_ms} ms / TTL={h.ttl}" if h.latency_ms is not None or h.ttl else "—")
        nb = ", ".join(h.netbios_names[:5]) or "—"
        if h.workgroup:
            nb += f"  (工作组: {h.workgroup})"
        self.ov_labels["nb"].setText(nb)
        upnp = " | ".join(x for x in (h.upnp_server, h.mdns_info) if x) or "—"
        self.ov_labels["upnp"].setText(upnp)
        self.ov_labels["src"].setText(", ".join(h.sources))

        ops = h.open_ports()
        self.port_count_label.setText(f"{len(ops)} 个开放端口（双击端口做 Nmap -sV）")
        self.port_table.set_rows(
            [[p.port, p.protocol, p.state, p.service or "—", p.version_text or "—"] for p in ops],
            preserve_selection_col=0,
        )
        # 证据文本
        lines = [f"目标：{h.ip} ({h.hostname or '无主机名'})", "=" * 54, "【操作系统与设备指纹证据】"]
        if h.os_evidence:
            for idx, ev in enumerate(h.os_evidence, 1):
                lines.append(f"{idx:2d}. {ev}")
        else:
            lines.append("（暂无记录的证据条目，建议运行 Nmap -O 或服务识别）")
        lines.append("\n【说明】未标注 Nmap 的 OS 名称为多信号启发式推测（TTL 跳数会受路由影响，端口/Telnet/NetBIOS 等特征可能共存），精确版本请以 Nmap -O 或 smb-os-discovery 为准。")
        if h.scripts:
            lines.append("\n【主机级 NSE 脚本输出】")
            for k, v in h.scripts.items():
                lines.append(f"\n[{k}]\n{v}")
        self.evidence_text.setPlainText("\n".join(lines))

    # ---- 详情与快捷动作 ----
    def _selected_hosts(self) -> list[HostInfo]:
        ips = []
        for r in self.table.selected_row_indices():
            it = self.table.item(r, 0)
            if it:
                ips.append(it.text())
        return [self.view_hosts[ip] for ip in ips if ip in self.view_hosts]

    def _single_selected_ip(self) -> str:
        return self.current_ip or ""

    def _act_portscan(self) -> None:
        ip = self._single_selected_ip()
        if ip:
            self.ctx.portscan_requested.emit(ip, "", True)

    def _act_nmap(self, preset: str, ports: str) -> None:
        ip = self._single_selected_ip()
        if ip:
            self.ctx.nmap_requested.emit(ip, preset, ports, True)

    def _act_nmap_selected_ports(self) -> None:
        ip = self._single_selected_ip()
        h = self.view_hosts.get(ip)
        if not h:
            return
        sel_rows = self.port_table.selected_row_indices()
        if sel_rows:
            ports = sorted({int(self.port_table.item(r, 0).text()) for r in sel_rows if self.port_table.item(r, 0)})
        else:
            ports = h.open_port_numbers()
        if not ports:
            QMessageBox.information(self, "无开放端口", "当前列表没有已知开放端口，可先运行端口扫描。")
            return
        ptext = ",".join(str(p) for p in ports)
        self.ctx.nmap_requested.emit(ip, "service", ptext, True)

    def _on_port_double(self, index) -> None:
        ip = self._single_selected_ip()
        port_item = self.port_table.item(index.row(), 0)
        if ip and port_item:
            self.ctx.nmap_requested.emit(ip, "service", port_item.text(), True)

    def _act_cli_ping(self) -> None:
        ip = self._single_selected_ip()
        if ip:
            self.ctx.cli_requested.emit("ping", {"target": ip, "count": 4, "timeout_ms": 1000, "size": 0, "ttl": 0, "resolve": False, "forever": False}, True)

    def _act_cli_tracert(self) -> None:
        ip = self._single_selected_ip()
        if ip:
            self.ctx.cli_requested.emit("tracert", {"target": ip, "max_hops": 30, "timeout_ms": 1000, "no_dns": True, "ipv6": ":" in ip}, True)

    def _act_http_open(self) -> None:
        ip = self._single_selected_ip()
        if ip:
            webbrowser.open(f"http://{ip}")

    def _act_copy_summary(self) -> None:
        h = self.view_hosts.get(self._single_selected_ip())
        if h:
            text = f"IP: {h.ip}\n主机名: {h.hostname}\nMAC: {h.mac}\n厂商: {h.vendor}\nOS: {h.os_name}\n设备类型: {h.device_type}\n开放端口: {', '.join(str(p.port) for p in h.open_ports())}\n延迟: {h.latency_ms} ms"
            QGuiApplication.clipboard().setText(text)
            self.ctx.log_message.emit(f"已复制 {h.ip} 的主机摘要到剪贴板。")

    def _row_cli_action(self, rows: list[int], tool: str) -> None:
        for r in rows:
            it = self.table.item(r, 0)
            if it:
                ip = it.text()
                if tool == "ping":
                    values = {"target": ip, "count": 4, "timeout_ms": 1000, "size": 0, "ttl": 0, "resolve": False, "forever": False}
                else:
                    values = {"target": ip, "max_hops": 30, "timeout_ms": 1000, "no_dns": True, "ipv6": ":" in ip}
                self.ctx.cli_requested.emit(tool, values, True)
                return

    def _row_nmap_service(self, rows: list[int]) -> None:
        for r in rows:
            it = self.table.item(r, 0)
            if it:
                self.ctx.nmap_requested.emit(it.text(), "service", "", True)
                return

    def _row_device_workbench(self, rows: list[int]) -> None:
        for r in rows:
            it = self.table.item(r, 0)
            if it:
                self.ctx.device_requested.emit(it.text())
                return

    def _row_vuln_scan(self, rows: list[int]) -> None:
        for r in rows:
            it = self.table.item(r, 0)
            if it:
                self.ctx.vuln_requested.emit(it.text(), True)
                return

    def _copy_selected_ips(self, rows: list[int]) -> None:
        ips = [self.table.item(r, 0).text() for r in rows if self.table.item(r, 0)]
        QGuiApplication.clipboard().setText("\n".join(ips))

    def _export(self, fmt: str) -> None:
        if not self.view_list:
            QMessageBox.information(self, "暂无数据", "当前筛选结果为空，请先运行扫描。")
            return
        from ...reports import export_hosts

        ext = fmt
        path = str(Path.cwd() / f"hosts_{time.strftime('%Y%m%d_%H%M%S')}.{ext}")
        from ..widgets import choose_save_path

        save = choose_save_path(self, Path(path).name, f"{fmt.upper()} 文件 (*.{ext})")
        if save:
            items = list(self.view_list)  # 不可变快照，后台导出期间扫描结果变化不污染本次导出
            self.run_export_async(
                lambda: export_hosts(items, save, fmt),
                label="导出主机资产",
                on_success=lambda out: self.ctx.log_message.emit(f"已导出 {len(items)} 台主机到：{out}"),
            )


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
