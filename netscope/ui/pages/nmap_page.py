from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
import time
import webbrowser
from contextlib import contextmanager
from pathlib import Path

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from ...models import HostInfo, NmapReport, PortInfo
from ...nmap_parse import parse_nmap_xml
from ...nmap_runner import (
    PRESET_MAP,
    PRESETS,
    NmapConfig,
    apply_preset,
    assess_nmap_risks,
    build_nmap_args,
    format_command_preview,
    list_scan_history,
    load_history_report,
    save_scan_history,
)
from ...reports import export_nmap_report
from ...i18n import tr
from ...utils import is_admin
from ..base_page import BasePage, safe_running
from ..i18n_qt import original_text
from ..nse_dialog import NseScriptPickerDialog
from ..widgets import Card, ConsoleWidget, DataTable, Pill, choose_save_path, make_button, make_check

PROGRESS_RE = re.compile(r"(\d+(?:\.\d+)?)%\s*done", re.I)
DISC_OPEN_RE = re.compile(r"Discovered open port\s+(\d+)/(tcp|udp)", re.I)


def _ip_key(ip: str):
    from ...utils import ip_sort_key

    return ip_sort_key(ip)


@contextmanager
def _blocked(widgets):
    old = [w.blockSignals(True) for w in widgets]
    try:
        yield
    finally:
        for w, prev in zip(widgets, old):
            w.blockSignals(prev)


class NmapPage(BasePage):
    page_title = "Nmap 图形工作台"
    page_subtitle = "参数可视化编排 · NSE 脚本库检索 · 实时终端流 · XML 结构化解析 · 历史与报告导出"

    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, parent)
        self.proc = None
        self._active_xml: Path | None = None
        self._active_cmd_str = ""
        self._pending_lines: list[str] = []
        self._live_open_ports: set[tuple[str, int]] = set()
        self._live_host_ip = ""
        self._console_flush_timer = QTimer(self)
        self._console_flush_timer.setInterval(90)
        self._console_flush_timer.timeout.connect(self._flush_console)

        self.elapsed_timer = QTimer(self)
        self.elapsed_timer.setInterval(500)
        self.elapsed_timer.timeout.connect(self._tick_elapsed)
        self._run_started = 0.0

        self.preview_timer = QTimer(self)
        self.preview_timer.setSingleShot(True)
        self.preview_timer.setInterval(110)
        self.preview_timer.timeout.connect(self._update_preview)

        self.current_report: NmapReport | None = None
        self.selected_host_ip: str = ""
        self._all_input_widgets: list[QWidget] = []

        main_split = QSplitter(Qt.Orientation.Horizontal)
        self.root.addWidget(main_split, 1)

        # ================= 左侧参数面板 =================
        left_container = QWidget()
        left_layout = QVBoxLayout(left_container)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(8)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll_content = QWidget()
        sc_lay = QVBoxLayout(scroll_content)
        sc_lay.setContentsMargins(2, 2, 6, 4)
        sc_lay.setSpacing(9)
        scroll.setWidget(scroll_content)
        left_layout.addWidget(scroll, 1)

        # 预设与目标
        preset_card = Card("快速预设模板")
        self.preset_combo = QComboBox()
        for p in PRESETS:
            self.preset_combo.addItem(p.name, p.id)
        self.preset_combo.currentIndexChanged.connect(self._on_preset_selected)
        preset_card.body.addWidget(self.preset_combo)
        self.preset_desc = QLabel("")
        self.preset_desc.setWordWrap(True)
        self.preset_desc.setProperty("kind", "muted")
        preset_card.body.addWidget(self.preset_desc)
        sc_lay.addWidget(preset_card)

        target_card = Card("扫描目标", "支持多行、逗号、CIDR 或范围")
        self.target_edit = QPlainTextEdit()
        self.target_edit.setPlaceholderText("如 192.168.0.0/24 或 192.168.0.1-50\n也支持域名、多行粘贴")
        self.target_edit.setMaximumHeight(64)
        target_card.body.addWidget(self.target_edit)
        tbtn_row = QHBoxLayout()
        tbtn_row.addWidget(make_button("填入本网段", "ghost", on_click=self._fill_local_subnet))
        tbtn_row.addWidget(make_button("填入本机", "ghost", on_click=self._fill_local_ip))
        tbtn_row.addStretch(1)
        target_card.body.addLayout(tbtn_row)
        sc_lay.addWidget(target_card)

        # 端口与技术
        tech_card = Card("端口范围与扫描技术")
        port_row = QHBoxLayout()
        self.ports_mode_combo = QComboBox()
        for label, val in (
            ("Nmap 默认 (~1000)", "default"),
            ("Top N 频率端口", "top"),
            ("自定义端口列表", "list"),
            ("全部端口 -p-", "all"),
            ("不扫端口 (-sn 存活)", "none"),
        ):
            self.ports_mode_combo.addItem(label, val)
        self.ports_mode_combo.currentIndexChanged.connect(self._update_port_mode_states)
        port_row.addWidget(self.ports_mode_combo, 1)
        self.top_spin = QSpinBox()
        self.top_spin.setRange(1, 65535)
        self.top_spin.setValue(100)
        self.top_spin.setPrefix("Top ")
        port_row.addWidget(self.top_spin)
        tech_card.body.addLayout(port_row)

        self.ports_edit = QLineEdit("22,80,443,445,3389")
        self.ports_edit.setPlaceholderText("如 22,80,443 或 1-1024")
        tech_card.body.addWidget(self.ports_edit)

        # 扫描技术 4 列紧凑排布（替代 2 列 4 行 + 说明文字，减少纵向占用）
        from PySide6.QtWidgets import QCheckBox

        tg = QGridLayout()
        tg.setHorizontalSpacing(4)
        tg.setVerticalSpacing(4)
        tech_defs = [
            ("sS", "-sS SYN"),
            ("sT", "-sT 连接"),
            ("sA", "-sA ACK"),
            ("sU", "-sU UDP"),
            ("sV", "-sV 版本"),
            ("O", "-O 系统"),
            ("sC", "-sC 脚本"),
        ]
        self.tech_cbs = {}
        for idx, (key, label) in enumerate(tech_defs):
            cb = QCheckBox(label)
            cb.setToolTip("TCP 方式 sS/sT/sA 互斥；全部不勾则由 Nmap 按当前权限自动选择")
            self.tech_cbs[key] = cb
            tg.addWidget(cb, idx // 4, idx % 4)
        tech_card.body.addLayout(tg)
        for k in ("sS", "sT", "sA"):
            self.tech_cbs[k].toggled.connect(lambda checked, _k=k: self._on_tcp_tech(_k, checked))
        sc_lay.addWidget(tech_card)

        # NSE 脚本（精简为一行输入 + 一行按钮；script-args 收入高级面板）
        nse_card = Card("NSE 脚本（--script）")
        self.scripts_edit = QLineEdit()
        self.scripts_edit.setPlaceholderText("如 http-title,smb-os-discovery")
        nse_card.body.addWidget(self.scripts_edit)
        nse_btn_row = QHBoxLayout()
        nse_btn_row.setSpacing(5)
        nse_btn_row.addWidget(make_button("浏览脚本库", "", "search", self._open_script_picker))
        nse_btn_row.addWidget(make_button("常用", "ghost", on_click=lambda: self._set_scripts("smb-os-discovery,nbstat,http-title,http-server-header,ssh-hostkey,ssl-cert")))
        nse_btn_row.addWidget(make_button("Web", "ghost", on_click=lambda: self._set_scripts("http-title,http-headers,http-server-header,ssl-cert,http-methods")))
        nse_btn_row.addWidget(make_button("清空", "ghost", on_click=lambda: self._set_scripts("")))
        nse_btn_row.addStretch(1)
        nse_card.body.addLayout(nse_btn_row)
        sc_lay.addWidget(nse_card)

        # 高级参数统一收纳进一个 CollapsibleSection（内部不再套 QGroupBox）
        from ..widgets import CollapsibleSection

        self.adv_section = CollapsibleSection("高级时序、性能与主机发现参数", "时序 T3 · 存活自动 · 无速率限制", expanded=False)
        ag = QGridLayout()
        ag.setHorizontalSpacing(8)
        ag.setVerticalSpacing(6)
        self.adv_section.add_layout(ag)

        ag.addWidget(QLabel("时序模板"), 0, 0)
        self.timing_combo = QComboBox()
        for label, val in (("T0 极慢隐蔽", "T0"), ("T1 缓慢", "T1"), ("T2 礼貌", "T2"), ("T3 正常", "T3"), ("T4 快速（推荐）", "T4"), ("T5 激进", "T5")):
            self.timing_combo.addItem(label, val)
        self.timing_combo.setCurrentIndex(3)
        ag.addWidget(self.timing_combo, 0, 1)

        ag.addWidget(QLabel("详细程度"), 0, 2)
        self.verbose_combo = QComboBox()
        self.verbose_combo.addItem("-v 实时端口输出", 1)
        self.verbose_combo.addItem("默认（无 -v）", 0)
        self.verbose_combo.addItem("-vv 非常详细", 2)
        ag.addWidget(self.verbose_combo, 0, 3)

        ag.addWidget(QLabel("min-rate"), 1, 0)
        self.min_rate_spin = QSpinBox()
        self.min_rate_spin.setRange(0, 200000)
        self.min_rate_spin.setSuffix(" pps")
        ag.addWidget(self.min_rate_spin, 1, 1)
        ag.addWidget(QLabel("max-rate"), 1, 2)
        self.max_rate_spin = QSpinBox()
        self.max_rate_spin.setRange(0, 200000)
        self.max_rate_spin.setSuffix(" pps")
        ag.addWidget(self.max_rate_spin, 1, 3)

        ag.addWidget(QLabel("max-retries"), 2, 0)
        self.retries_spin = QSpinBox()
        self.retries_spin.setRange(-1, 100)
        self.retries_spin.setValue(-1)
        self.retries_spin.setSpecialValueText("默认")
        ag.addWidget(self.retries_spin, 2, 1)
        ag.addWidget(QLabel("统计输出间隔"), 2, 2)
        self.stats_spin = QSpinBox()
        self.stats_spin.setRange(0, 120)
        self.stats_spin.setValue(3)
        self.stats_spin.setSuffix(" s")
        ag.addWidget(self.stats_spin, 2, 3)

        ag.addWidget(QLabel("主机超时"), 3, 0)
        self.host_timeout_edit = QLineEdit()
        self.host_timeout_edit.setPlaceholderText("如 10s，留空不限")
        ag.addWidget(self.host_timeout_edit, 3, 1)
        ag.addWidget(QLabel("最小并行"), 3, 2)
        self.min_par_spin = QSpinBox()
        self.min_par_spin.setRange(0, 10000)
        ag.addWidget(self.min_par_spin, 3, 3)

        ag.addWidget(QLabel("max-parallelism"), 4, 0)
        self.max_par_spin = QSpinBox()
        self.max_par_spin.setRange(0, 10000)
        ag.addWidget(self.max_par_spin, 4, 1)
        ag.addWidget(QLabel("DNS 解析"), 4, 2)
        self.dns_combo = QComboBox()
        self.dns_combo.addItem("不解析 (-n，快)", "none")
        self.dns_combo.addItem("Nmap 默认解析", "auto")
        self.dns_combo.addItem("系统 DNS", "system")
        ag.addWidget(self.dns_combo, 4, 3)

        flags_lay = QHBoxLayout()
        self.ipv6_cb = make_check("-6 IPv6", False)
        self.unprivileged_cb = make_check("--unprivileged 强制无特权模式", False)
        self.reason_cb = make_check("--reason 显示原因", True)
        self.traceroute_cb = make_check("--traceroute 路由追踪", False)
        flags_lay.addWidget(self.ipv6_cb)
        flags_lay.addWidget(self.unprivileged_cb)
        flags_lay.addWidget(self.reason_cb)
        flags_lay.addWidget(self.traceroute_cb)
        ag.addLayout(flags_lay, 5, 0, 1, 4)

        ag.addWidget(QLabel("附加参数"), 6, 0)
        self.extra_args_edit = QLineEdit()
        self.extra_args_edit.setPlaceholderText("透传给 Nmap 的其他参数（不能重复指定 -oX 等输出文件）")
        ag.addWidget(self.extra_args_edit, 6, 1, 1, 3)

        # 原先散落在端口卡/NSE 卡里的次级选项统一放进高级折叠区（控件属性名与创建顺序保持不变）
        self.version_light_cb = make_check("轻量版本 (--version-light)", True)
        self.version_light_cb.setToolTip("--version-light 使用轻量探测强度，减少服务识别耗时")
        self.osscan_limit_cb = make_check("--osscan-limit", False)
        self.osscan_guess_cb = make_check("--osscan-guess", False)
        sub_opts = QHBoxLayout()
        sub_opts.addWidget(self.version_light_cb)
        sub_opts.addWidget(self.osscan_limit_cb)
        sub_opts.addWidget(self.osscan_guess_cb)
        sub_opts.addStretch(1)
        self.adv_section.add_layout(sub_opts)

        ping_row = QHBoxLayout()
        ping_row.addWidget(QLabel("主机存活探测"))
        self.ping_combo = QComboBox()
        for label, val in (("自动（推荐）", "auto"), ("跳过存活探测 (-Pn)", "Pn"), ("ARP Ping (-PR)", "PR"), ("ICMP Echo (-PE)", "PE"), ("TCP Ping (-PS)", "PS")):
            self.ping_combo.addItem(label, val)
        ping_row.addWidget(self.ping_combo, 1)
        self.adv_section.add_layout(ping_row)

        sa_row = QHBoxLayout()
        sa_row.addWidget(QLabel("script-args"))
        self.script_args_edit = QLineEdit()
        self.script_args_edit.setPlaceholderText("可选，如 http.useragent=NetScope")
        sa_row.addWidget(self.script_args_edit, 1)
        self.adv_section.add_layout(sa_row)

        sc_lay.addWidget(self.adv_section)
        sc_lay.addStretch(1)

        # 高级参数摘要随关键项联动更新（折叠时也能看出当前时序与存活策略）
        def _sync_adv_sum(*_args) -> None:
            t = self.timing_combo.currentData()
            p = original_text(self.ping_combo).split("（")[0].split(" (")[0]
            r = f"min-rate {self.min_rate_spin.value()}" if self.min_rate_spin.value() > 0 else "不限速"
            self.adv_section.set_summary(f"时序 {t} · 存活 {p} · {r}")

        for w in (self.timing_combo, self.ping_combo):
            w.currentIndexChanged.connect(_sync_adv_sum)
        self.min_rate_spin.valueChanged.connect(_sync_adv_sum)

        # 左下角固定操作栏（不随滚动隐藏）
        exec_card = Card()
        exec_row1 = QHBoxLayout()
        self.start_btn = make_button("开始 Nmap 扫描", "primary", "play", self.start_scan)
        self.stop_btn = make_button("停止", "danger", "stop", self.stop_scan)
        self.stop_btn.setEnabled(False)
        exec_row1.addWidget(self.start_btn, 2)
        exec_row1.addWidget(self.stop_btn, 1)
        exec_card.body.addLayout(exec_row1)

        exec_row2 = QHBoxLayout()
        exec_row2.setSpacing(6)
        self.history_combo = QComboBox()
        self.history_combo.setMinimumWidth(120)
        exec_row2.addWidget(self.history_combo, 1)
        exec_row2.addWidget(make_button("载入", "ghost", on_click=self.load_selected_history))
        exec_row2.addWidget(make_button("导入 XML", "ghost", "folder", self.import_xml))
        exec_card.body.addLayout(exec_row2)
        left_layout.addWidget(exec_card)
        # 左侧面板硬限宽，防止长占位文本把最小宽度提示撑大到半屏，挤压右侧终端与结果区
        left_container.setMinimumWidth(360)
        left_container.setMaximumWidth(412)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        main_split.addWidget(left_container)

        # ================= 右侧预览 + 输出/结果 =================
        right_widget = QWidget()
        right_lay = QVBoxLayout(right_widget)
        right_lay.setContentsMargins(0, 0, 0, 0)
        right_lay.setSpacing(8)

        preview_card = Card("命令预览（不经 Shell 直接执行）")
        self.risk_pill = Pill("常规参数", "ok")
        preview_card.add_header_widget(self.risk_pill)
        preview_card.add_header_widget(make_button("复制命令", "ghost", "copy", self._copy_preview))
        self.preview_edit = QPlainTextEdit()
        self.preview_edit.setReadOnly(True)
        self.preview_edit.setProperty("mono", True)
        self.preview_edit.setMaximumHeight(60)
        preview_card.body.addWidget(self.preview_edit)
        self.risk_hint = QLabel("")
        self.risk_hint.setProperty("kind", "muted")
        self.risk_hint.setWordWrap(False)
        self.risk_hint.setStyleSheet("font-size: 11px;")
        preview_card.body.addWidget(self.risk_hint)
        right_lay.addWidget(preview_card)

        self.right_tabs = QTabWidget()
        right_lay.addWidget(self.right_tabs, 1)

        # Tab 0 实时终端
        term_tab = QWidget()
        term_lay = QVBoxLayout(term_tab)
        term_lay.setContentsMargins(8, 8, 8, 8)
        stat_row = QHBoxLayout()
        self.state_pill = Pill("就绪", "muted")
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setMaximumWidth(280)
        self.status_label = QLabel("尚未运行扫描。可先选预设模板，再点开始。")
        self.status_label.setProperty("kind", "muted")
        stat_row.addWidget(self.state_pill)
        stat_row.addWidget(self.progress_bar)
        stat_row.addWidget(self.status_label, 1)
        term_lay.addLayout(stat_row)
        self.console = ConsoleWidget("Nmap 实时输出")
        term_lay.addWidget(self.console, 1)
        self.right_tabs.addTab(term_tab, "实时终端输出")

        # Tab 1 结构化结果
        res_tab = QWidget()
        res_lay = QVBoxLayout(res_tab)
        res_lay.setContentsMargins(8, 8, 8, 8)

        res_filter = QHBoxLayout()
        self.host_search = QLineEdit()
        self.host_search.setPlaceholderText("过滤结构化主机（IP、MAC、厂商、OS、端口…）")
        self.host_search.textChanged.connect(self._render_hosts_table)
        self.host_summary_pill = Pill("在线 0 台", "info")
        res_filter.addWidget(self.host_summary_pill)
        res_filter.addWidget(self.host_search, 1)
        res_filter.addWidget(make_button("把本报告主机导入资产库", "ghost", "radar", self._merge_report_to_assets))
        res_lay.addLayout(res_filter)

        res_split = QSplitter(Qt.Orientation.Vertical)
        self.hosts_table = DataTable(["IP", "主机名", "MAC", "厂商", "操作系统", "OS 匹配", "开放端口", "延迟(ms)"], multi=True, stretch_last=False)
        self.hosts_table.set_default_widths([115, 130, 130, 140, 240, 78, 160, 76])
        self.hosts_table.horizontalHeader().setStretchLastSection(True)
        self.hosts_table.itemSelectionChanged.connect(self._on_host_selected)
        res_split.addWidget(self.hosts_table)

        lower_split = QSplitter(Qt.Orientation.Horizontal)
        ports_wrap = QWidget()
        ports_lay = QVBoxLayout(ports_wrap)
        ports_lay.setContentsMargins(0, 0, 0, 0)
        pb_row = QHBoxLayout()
        self.ports_pill = Pill("端口 0", "muted")
        self.only_open_cb = make_check("仅看开放端口", True)
        self.only_open_cb.toggled.connect(self._render_ports_for_host)
        pb_row.addWidget(self.ports_pill)
        pb_row.addWidget(self.only_open_cb)
        pb_row.addStretch(1)
        ports_lay.addLayout(pb_row)
        self.ports_table = DataTable(["端口", "协议", "状态", "服务", "版本 / 详情", "NSE"], multi=False, stretch_last=True)
        self.ports_table.set_default_widths([58, 50, 72, 100, 230, 45])
        self.ports_table.itemSelectionChanged.connect(self._on_port_selected)
        ports_lay.addWidget(self.ports_table, 1)
        lower_split.addWidget(ports_wrap)

        sv_wrap = QWidget()
        sv_lay = QVBoxLayout(sv_wrap)
        sv_lay.setContentsMargins(0, 0, 0, 0)
        sv_title = QLabel("脚本输出 / OS 候选指纹 / 服务证据")
        sv_title.setProperty("kind", "cardTitle")
        sv_lay.addWidget(sv_title)
        self.script_view = QPlainTextEdit()
        self.script_view.setReadOnly(True)
        self.script_view.setProperty("mono", True)
        sv_lay.addWidget(self.script_view, 1)
        lower_split.addWidget(sv_wrap)
        lower_split.setSizes([430, 430])
        res_split.addWidget(lower_split)
        res_split.setSizes([300, 360])
        res_lay.addWidget(res_split, 1)

        # 导出栏
        export_row = QHBoxLayout()
        # 导出属于辅助操作，统一 ghost 弱按钮，不与“开始 Nmap 扫描”主按钮争抢注意力
        export_row.addWidget(make_button("导出 HTML 报告", "ghost", "export", lambda: self.export_report("html")))
        export_row.addWidget(make_button("导出 CSV", "ghost", "export", lambda: self.export_report("csv")))
        export_row.addWidget(make_button("导出 XML", "ghost", "export", lambda: self.export_report("xml")))
        menu = QMenu(self)
        more_btn = make_button("更多格式")
        menu.addAction("导出 JSON（含完整字段）", lambda: self.export_report("json"))
        menu.addAction("导出 TXT 文本报告", lambda: self.export_report("txt"))
        menu.addSeparator()
        menu.addAction("保存实时终端输出 TXT", self._save_console_txt)
        more_btn.setMenu(menu)
        export_row.addWidget(more_btn)
        export_row.addStretch(1)
        self.export_status = QLabel("")
        self.export_status.setProperty("kind", "muted")
        export_row.addWidget(self.export_status)
        res_lay.addLayout(export_row)
        self.right_tabs.addTab(res_tab, "结构化扫描结果")

        main_split.addWidget(right_widget)
        main_split.setSizes([384, 1000])
        main_split.setStretchFactor(0, 0)
        main_split.setStretchFactor(1, 1)

        # 绑定预览刷新信号（在所有控件创建后统一收集）
        self._collect_input_widgets()
        self._wire_preview_signals()

        # 初始化默认预设 quick
        self.apply_config_to_widgets(apply_preset("quick"))
        self._reload_history_combo()
        self.ctx.environment_changed.connect(self._update_preview)

    # ---------------- 表单与配置同步 ----------------
    def _collect_input_widgets(self) -> None:
        self._all_input_widgets = [
            self.target_edit, self.ports_mode_combo, self.top_spin, self.ports_edit,
            self.ping_combo, self.version_light_cb, self.osscan_limit_cb, self.osscan_guess_cb,
            self.scripts_edit, self.script_args_edit, self.timing_combo, self.verbose_combo,
            self.min_rate_spin, self.max_rate_spin, self.retries_spin, self.stats_spin,
            self.host_timeout_edit, self.min_par_spin, self.max_par_spin, self.dns_combo,
            self.ipv6_cb, self.unprivileged_cb, self.reason_cb, self.traceroute_cb, self.extra_args_edit,
            *self.tech_cbs.values(),
        ]

    def _wire_preview_signals(self) -> None:
        schedule = lambda *_: self.preview_timer.start()
        for w in self._all_input_widgets:
            if isinstance(w, QPlainTextEdit) or isinstance(w, QLineEdit):
                w.textChanged.connect(schedule)
            elif isinstance(w, QComboBox):
                w.currentIndexChanged.connect(schedule)
            elif isinstance(w, (QSpinBox,)):
                w.valueChanged.connect(schedule)
            else:
                # QCheckBox
                w.toggled.connect(schedule)
        self._update_port_mode_states()
        self._update_preview()

    def _on_preset_selected(self) -> None:
        pid = self.preset_combo.currentData() or "custom"
        cfg = apply_preset(pid, self.read_config())
        self.apply_config_to_widgets(cfg)
        self.preset_desc.setText(PRESET_MAP[pid].description)

    def _on_tcp_tech(self, key: str, checked: bool) -> None:
        if checked:
            with _blocked([self.tech_cbs[k] for k in ("sS", "sT", "sA") if k != key]):
                for k in ("sS", "sT", "sA"):
                    if k != key:
                        self.tech_cbs[k].setChecked(False)
        self.preview_timer.start()

    def _update_port_mode_states(self) -> None:
        mode = self.ports_mode_combo.currentData()
        self.top_spin.setEnabled(mode == "top")
        self.ports_edit.setEnabled(mode == "list")
        for key, cb in self.tech_cbs.items():
            if key == "sU" and mode == "none":
                cb.setEnabled(False)
            elif mode == "none":
                cb.setEnabled(False)
            else:
                cb.setEnabled(True)

    def read_config(self) -> NmapConfig:
        return NmapConfig(
            target=self.target_edit.toPlainText().strip(),
            preset=self.preset_combo.currentData() or "custom",
            ports_mode=self.ports_mode_combo.currentData() or "default",
            top_ports=self.top_spin.value(),
            ports=self.ports_edit.text(),
            scan_types=[k for k, cb in self.tech_cbs.items() if cb.isChecked()],
            ping_mode=self.ping_combo.currentData() or "auto",
            timing=self.timing_combo.currentData() or "T3",
            min_rate=self.min_rate_spin.value(),
            max_rate=self.max_rate_spin.value(),
            retries=self.retries_spin.value(),
            host_timeout=self.host_timeout_edit.text(),
            min_parallelism=self.min_par_spin.value(),
            max_parallelism=self.max_par_spin.value(),
            dns=self.dns_combo.currentData() or "none",
            ipv6=self.ipv6_cb.isChecked(),
            unprivileged=self.unprivileged_cb.isChecked(),
            reason=self.reason_cb.isChecked(),
            verbose=int(self.verbose_combo.currentData()),
            version_light=self.version_light_cb.isChecked(),
            osscan_limit=self.osscan_limit_cb.isChecked(),
            osscan_guess=self.osscan_guess_cb.isChecked(),
            traceroute=self.traceroute_cb.isChecked(),
            scripts=self.scripts_edit.text(),
            script_args=self.script_args_edit.text(),
            extra_args=self.extra_args_edit.text(),
            stats_every=self.stats_spin.value(),
        )

    def apply_config_to_widgets(self, cfg: NmapConfig) -> None:
        with _blocked([self.preset_combo, *self._all_input_widgets]):
            idx = self.preset_combo.findData(cfg.preset)
            self.preset_combo.setCurrentIndex(idx if idx >= 0 else self.preset_combo.findData("custom"))
            self.preset_desc.setText(PRESET_MAP.get(cfg.preset, PRESET_MAP["custom"]).description)
            self.target_edit.setPlainText(cfg.target)
            pm_idx = self.ports_mode_combo.findData(cfg.ports_mode)
            self.ports_mode_combo.setCurrentIndex(max(0, pm_idx))
            self.top_spin.setValue(cfg.top_ports)
            self.ports_edit.setText(cfg.ports)
            for k, cb in self.tech_cbs.items():
                cb.setChecked(k in cfg.scan_types)
            p_idx = self.ping_combo.findData(cfg.ping_mode)
            self.ping_combo.setCurrentIndex(max(0, p_idx))
            self.version_light_cb.setChecked(cfg.version_light)
            self.osscan_limit_cb.setChecked(cfg.osscan_limit)
            self.osscan_guess_cb.setChecked(cfg.osscan_guess)
            self.scripts_edit.setText(cfg.scripts)
            self.script_args_edit.setText(cfg.script_args)
            t_idx = self.timing_combo.findData(cfg.timing)
            self.timing_combo.setCurrentIndex(max(0, t_idx))
            v_idx = self.verbose_combo.findData(cfg.verbose)
            self.verbose_combo.setCurrentIndex(max(0, v_idx))
            self.min_rate_spin.setValue(max(0, cfg.min_rate))
            self.max_rate_spin.setValue(max(0, cfg.max_rate))
            self.retries_spin.setValue(cfg.retries)
            self.stats_spin.setValue(cfg.stats_every)
            self.host_timeout_edit.setText(cfg.host_timeout)
            self.min_par_spin.setValue(cfg.min_parallelism)
            self.max_par_spin.setValue(cfg.max_parallelism)
            d_idx = self.dns_combo.findData(cfg.dns)
            self.dns_combo.setCurrentIndex(max(0, d_idx))
            self.ipv6_cb.setChecked(cfg.ipv6)
            self.unprivileged_cb.setChecked(cfg.unprivileged)
            self.reason_cb.setChecked(cfg.reason)
            self.traceroute_cb.setChecked(cfg.traceroute)
            self.extra_args_edit.setText(cfg.extra_args)
        self._update_port_mode_states()
        self._update_preview()

    def _update_preview(self) -> None:
        cfg = self.read_config()
        try:
            args = build_nmap_args(cfg, r"<自动生成 XML 临时文件>")
            self.preview_edit.setPlainText(format_command_preview(self.ctx.nmap_path, args))
            msgs, strong = assess_nmap_risks(cfg, self.ctx.nmap_path, is_admin())
            if strong:
                danger_msgs = [m for lvl, m in msgs if lvl == "danger"]
                first = (danger_msgs or [m for _, m in msgs])[0]
                self.risk_pill.set_tone("danger", "高风险 · 运行前需确认")
                self.risk_hint.setText(first)
            elif msgs:
                self.risk_pill.set_tone("warn", "注意参数影响")
                self.risk_hint.setText(msgs[0][1])
            else:
                self.risk_pill.set_tone("ok", "常规扫描参数")
                self.risk_hint.setText("未检测到激进发包速率或高风险 NSE 类别。")
        except ValueError as exc:
            self.preview_edit.setPlainText(f"{tr('[参数需完善]')} {tr(str(exc))}")
            self.risk_pill.set_tone("warn", "参数待完善")
            self.risk_hint.setText(str(exc))

    def _copy_preview(self) -> None:
        from PySide6.QtWidgets import QApplication

        QApplication.clipboard().setText(self.preview_edit.toPlainText())
        self.ctx.log_message.emit("已复制 Nmap 命令到剪贴板。")

    def _fill_local_subnet(self) -> None:
        # 用户主动点击按钮：读缓存立即返回；缓存尚未就绪时提示稍后重试（不阻塞主线程等待子进程）
        subs = self.ctx.inventory.local_subnets(include_virtual=False, allow_wait=False)
        default = next((s for s in subs if s["default"]), subs[0] if subs else None)
        if default:
            self.target_edit.setPlainText(default["cidr"])
        elif not self.ctx.inventory.has_net_context():
            QMessageBox.information(self, "本机网段仍在识别", "本机路由/网卡信息仍在后台识别中，请稍等 1-2 秒后重试，或直接手动输入目标网段。")
        else:
            self.target_edit.setPlainText("192.168.1.0/24")

    def _fill_local_ip(self) -> None:
        primary = self.ctx.inventory.primary_interface(self.ctx.inventory.get_interfaces(allow_wait=False))
        if primary and primary.ipv4:
            self.target_edit.setPlainText(primary.ipv4[0])
        elif not self.ctx.inventory.has_net_context():
            QMessageBox.information(self, "本机地址仍在识别", "本机网卡信息仍在后台识别中，请稍等 1-2 秒后重试，或直接手动输入目标 IP。")
        else:
            self.target_edit.setPlainText("127.0.0.1")

    def _set_scripts(self, text: str) -> None:
        self.scripts_edit.setText(text)

    def _open_script_picker(self) -> None:
        if not self.ctx.nmap_path:
            QMessageBox.warning(self, "未找到 Nmap", "请先在“设置与诊断”中配置 Nmap 路径。")
            return
        dlg = NseScriptPickerDialog(self.ctx.nmap_path, self.scripts_edit.text(), self)
        if dlg.exec() == dlg.DialogCode.Accepted:
            self.scripts_edit.setText(dlg.selected_text())

    # ---------------- 外部联动入口 ----------------
    def configure_external(self, target: str, preset_id: str = "quick", ports: str = "", auto_start: bool = False) -> None:
        base = self.read_config()
        if preset_id in PRESET_MAP and preset_id != "custom":
            cfg = apply_preset(preset_id, base)
        else:
            cfg = base
            cfg.preset = "custom"
        if target:
            cfg.target = target
        if ports:
            cfg.ports_mode = "list"
            cfg.ports = ports
        cfg.preset = preset_id if preset_id in PRESET_MAP else "custom"
        self.apply_config_to_widgets(cfg)
        self.right_tabs.setCurrentIndex(0)
        if auto_start:
            QTimer.singleShot(120, self.start_scan)

    # ---------------- 运行与停止 ----------------
    def start_scan(self) -> None:
        if safe_running(self.proc):
            QMessageBox.information(self, "已有任务运行中", "当前 Nmap 工作台已有任务在运行，请先等待完成或点击“停止”。")
            return
        nmap_path = self.ctx.nmap_path
        if not nmap_path:
            QMessageBox.warning(self, "未找到 Nmap", "未找到 nmap.exe。可在设置页选择 Nmap 路径，或检查随包 nmap 目录。")
            return

        cfg = self.read_config()
        try:
            build_nmap_args(cfg, "validate.xml")
        except ValueError as exc:
            QMessageBox.warning(self, "参数错误", str(exc))
            return

        if not self.ctx.require_authorization(self):
            return

        msgs, strong = assess_nmap_risks(cfg, nmap_path, is_admin())
        if strong:
            if not self.ctx.confirm_risk(self, "Nmap 扫描风险确认", [m for _, m in msgs]):
                return

        tmp_dir = Path(tempfile.gettempdir()) / "NetScope"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        xml_path = (tmp_dir / f"nmap_{os.getpid()}_{int(time.time() * 1000)}.xml").resolve()
        args = build_nmap_args(cfg, str(xml_path))
        command = [nmap_path, *args]

        self._active_xml = xml_path
        self._active_cmd_str = format_command_preview(nmap_path, args)
        self._pending_lines.clear()
        self._live_open_ports.clear()
        self._live_host_ip = ""
        self.console.clear()
        self.console.append_line("$ " + self._active_cmd_str)
        self.console.append_line("[NetScope] Nmap 数据目录：" + str(Path(nmap_path).resolve().parent))
        self.console.append_line("")

        self.right_tabs.setCurrentIndex(0)
        self.progress_bar.setValue(0)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.state_pill.set_tone("info", "运行中")
        self.status_label.setText("Nmap 正在运行，实时输出如下…")
        self._run_started = time.perf_counter()
        self.elapsed_timer.start()
        self._console_flush_timer.start()

        nmap_dir = str(Path(nmap_path).resolve().parent)
        self.proc = self.run_process(
            command,
            on_line=self._on_nmap_line,
            on_finished=self._on_nmap_finished,
            on_failed=self._on_proc_failed,
            cwd=nmap_dir,
            extra_env={"NMAPDIR": nmap_dir},
        )

    def stop_scan(self) -> None:
        if self.proc is not None and safe_running(self.proc):
            self.status_label.setText("正在终止 Nmap 进程树（已写入 XML 的结果将尝试保留解析）…")
            self.state_pill.set_tone("warn", "正在停止")
            try:
                self.proc.cancel()
            except RuntimeError:
                pass

    def _on_nmap_line(self, line: str) -> None:
        self._pending_lines.append(line)
        hm = re.search(r"Nmap scan report for (?:\S+\s+\()?([^\s()]+)", line)
        if hm:
            self._live_host_ip = hm.group(1)
        m = PROGRESS_RE.search(line)
        if m:
            try:
                pct = max(0, min(100, int(float(m.group(1)))))
                self.progress_bar.setValue(pct)
            except ValueError:
                pass
        om = DISC_OPEN_RE.search(line)
        if om:
            self._live_open_ports.add((self._live_host_ip, int(om.group(1))))
            self.status_label.setText(f"运行中 · 实时发现 {len(self._live_open_ports)} 个开放端口，进度见上方")

    def _flush_console(self) -> None:
        if self._pending_lines:
            batch = self._pending_lines
            self._pending_lines = []
            self.console.append_lines(batch)

    def _tick_elapsed(self) -> None:
        el = time.perf_counter() - self._run_started
        if self.state_pill.text() in ("运行中", tr("运行中")):
            self.state_pill.setText(f"运行中 {format_hms(el)}")

    def _on_proc_failed(self, msg: str) -> None:
        self.status_label.setText(f"无法启动 Nmap：{msg}")
        self.state_pill.set_tone("danger", "启动失败")

    def _on_nmap_finished(self, code: int, elapsed: float, cancelled: bool) -> None:
        self.elapsed_timer.stop()
        self._console_flush_timer.stop()
        self._flush_console()
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.proc = None

        xml_path = self._active_xml
        self._active_xml = None
        cmd_str = self._active_cmd_str
        hist_limit = int(self.ctx.settings.get("history_limit", 50))
        self.state_pill.set_tone("info", "解析 XML 中")
        self.status_label.setText(f"进程结束（退出码 {code}），正在后台读取、归档并解析 Nmap XML 结构化结果…")

        def work(_p, _c):
            """后台线程：读取临时 XML（可能数十 MB）→ 删除临时文件 → 写入历史归档（裁剪旧记录）→ 解析结构化结果。

            这些全是磁盘 I/O + 解析计算，绝不能留在主线程（大范围扫描的 XML 可达数 MB～数十 MB）。
            """
            xml_text = ""
            if xml_path and xml_path.is_file():
                try:
                    xml_text = xml_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    xml_text = ""
                try:
                    xml_path.unlink(missing_ok=True)
                except OSError:
                    pass
            if not (xml_text and "<nmaprun" in xml_text):
                return {"ok": False, "reason": ""}
            try:
                rep = parse_nmap_xml(xml_text, include_down=False)
            except Exception as exc:
                return {"ok": False, "reason": f"XML 解析失败：{exc}"}
            rep.command = cmd_str
            meta_file = save_scan_history(rep, xml_text, limit=hist_limit)
            if meta_file:
                try:
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                    rep.raw_xml_path = meta.get("xml_file", "")
                except Exception:
                    pass
            if not rep.raw_xml_path and xml_text:
                from ...config import EXPORT_DIR

                fallback = EXPORT_DIR / f"last_scan_{int(time.time())}.xml"
                fallback.parent.mkdir(parents=True, exist_ok=True)
                fallback.write_text(xml_text, encoding="utf-8")
                rep.raw_xml_path = str(fallback)
            return {"ok": True, "report": rep}

        def done(res) -> None:
            if not isinstance(res, dict) or not res.get("ok"):
                self._on_no_xml_result(code, elapsed, cancelled, (res or {}).get("reason", "") if isinstance(res, dict) else "")
                return
            self._finish_with_report(res["report"], code, elapsed, cancelled)

        self.run_task(work, on_result=done, on_error=lambda msg: self._on_no_xml_result(code, elapsed, cancelled, f"XML 解析失败：{msg}"))

    def _on_no_xml_result(self, code: int, elapsed: float, cancelled: bool, extra: str) -> None:
        if cancelled:
            self.state_pill.set_tone("warn", "已取消")
            self.status_label.setText(f"扫描已手动停止（耗时 {elapsed:.1f}s）。{extra}")
        else:
            self.state_pill.set_tone("danger", f"失败 (code {code})")
            self.status_label.setText(f"未生成 XML 结果（退出码 {code}，耗时 {elapsed:.1f}s）。请查看上方 Nmap 报错输出。{extra}")
        self.right_tabs.setCurrentIndex(0)

    def _finish_with_report(self, report: NmapReport, code: int, elapsed: float, cancelled: bool) -> None:
        """后台线程已完成 XML 读取、历史归档与解析，本函数在主线程只做报告挂载与视图渲染。"""

        self.current_report = report
        self.selected_host_ip = report.hosts[0].ip if report.hosts else ""
        self.ctx.merge_hosts_bulk(report.hosts)
        self._render_report_views()

        if cancelled:
            self.state_pill.set_tone("warn", f"已停止 · 解析到 {len(report.hosts)} 台")
        elif code == 0:
            self.state_pill.set_tone("ok", "扫描完成")
        else:
            self.state_pill.set_tone("warn", f"退出码 {code}（已解析结果）")
        self.progress_bar.setValue(100 if code == 0 and not cancelled else self.progress_bar.value())
        self.status_label.setText(f"{report.summary or 'Nmap 扫描结束'} | 工作台耗时 {elapsed:.1f}s | 实时开放记录见终端。")
        self._reload_history_combo(select_first=True)
        self.right_tabs.setCurrentIndex(1)

    # ---------------- 结果渲染 ----------------
    def _render_report_views(self) -> None:
        self._render_hosts_table()
        self._render_ports_for_host()
        self._show_host_info_in_script_view(self.selected_host_ip)

    def _filtered_report_hosts(self) -> list[HostInfo]:
        if not self.current_report:
            return []
        q = self.host_search.text().strip().lower()
        out = []
        for h in self.current_report.hosts:
            open_str = " ".join(str(p.port) for p in h.open_ports())
            if q and q not in f"{h.ip} {h.hostname} {h.mac} {h.vendor} {h.os_name} {open_str}".lower():
                continue
            out.append(h)
        return out

    def _render_hosts_table(self) -> None:
        hs = self._filtered_report_hosts()
        total_rec = self.current_report.total_records if self.current_report else 0
        self.host_summary_pill.set_tone("info", f"在线 {len(hs)} 台（XML 记录 {total_rec}）")
        rows = []
        for h in hs:
            ops = h.open_ports()
            nums = [p.port for p in ops]
            ptext = ", ".join(map(str, nums[:12])) + (f" (+{len(nums) - 12})" if len(nums) > 12 else "")
            conf = f"{h.os_accuracy}%" if h.os_accuracy is not None else (f"{h.os_confidence}%" if h.os_confidence else "—")
            rows.append(
                [
                    (h.ip, _ip_key(h.ip)),
                    h.hostname or "—",
                    h.mac or "—",
                    h.vendor or "—",
                    h.os_name or "—",
                    conf,
                    (ptext or "—", len(nums)),
                    h.latency_ms if h.latency_ms is not None else -1,
                ]
            )
        self.hosts_table.set_rows(rows, preserve_selection_col=0)
        host_map = {h.ip: h for h in hs}
        for r in range(self.hosts_table.rowCount()):
            it = self.hosts_table.item(r, 0)
            h = host_map.get(it.text()) if it else None
            if h and h.latency_ms is None:
                lat = self.hosts_table.item(r, 7)
                if lat:
                    lat.setText("—")

        # 若当前 selected_host_ip 不在筛选后列表中，自动选第一行或清空
        visible_ips = {h.ip for h in hs}
        if self.selected_host_ip not in visible_ips:
            if hs:
                self.selected_host_ip = hs[0].ip
                self.hosts_table.selectRow(0)
            else:
                self.selected_host_ip = ""
                self.ports_table.set_rows([])
                self.script_view.clear()
                self.ports_pill.set_tone("muted", "端口 0")

    def _selected_report_host(self) -> HostInfo | None:
        if not self.current_report:
            return None
        rows = self.hosts_table.selected_row_indices()
        ip = self.selected_host_ip
        if rows:
            it = self.hosts_table.item(rows[0], 0)
            if it:
                ip = it.text()
        for h in self.current_report.hosts:
            if h.ip == ip:
                return h
        return self.current_report.hosts[0] if self.current_report.hosts else None

    def _on_host_selected(self) -> None:
        h = self._selected_report_host()
        if h:
            self.selected_host_ip = h.ip
            self._render_ports_for_host()
            self._show_host_info_in_script_view(h.ip)

    def _render_ports_for_host(self) -> None:
        h = self._selected_report_host()
        if not h:
            self.ports_table.set_rows([])
            self.ports_pill.set_tone("muted", "端口 0")
            return
        self.selected_host_ip = h.ip
        plist = [p for p in h.ports if p.state.startswith("open")] if self.only_open_cb.isChecked() else list(h.ports)
        plist.sort(key=lambda p: (p.port, p.protocol))
        self.ports_pill.set_tone("ok" if plist else "muted", f"端口 {len(plist)}（开放 {len(h.open_ports())}）")
        rows = [
            [
                (str(p.port), (p.port, p.protocol)),
                p.protocol.upper(),
                p.state,
                p.service or "—",
                p.version_text or "—",
                len(p.scripts),
            ]
            for p in plist
        ]
        self.ports_table.set_rows(rows, preserve_selection_col=None)
        if plist and not self.ports_table.selected_row_indices():
            self.ports_table.selectRow(0)
        self._on_port_selected()

    def _on_port_selected(self) -> None:
        h = self._selected_report_host()
        if not h:
            return
        rows = self.ports_table.selected_row_indices()
        if not rows:
            self._show_host_info_in_script_view(h.ip)
            return
        item = self.ports_table.item(rows[0], 0)
        key = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(key, tuple):
            self._show_host_info_in_script_view(h.ip)
            return
        port, proto = key
        found = next((p for p in h.ports if p.port == port and p.protocol == proto), None)
        if not found:
            return
        lines = [
            f"端口 {found.port}/{found.protocol}    状态: {found.state}    原因: {found.reason or '-'}",
            f"服务: {found.service or '-'}    产品: {found.product or '-'}    版本: {found.version or '-'}",
            f"附加信息: {found.extra_info or '-'}",
        ]
        if found.banner:
            lines.append(f"Banner: {found.banner}")
        if found.scripts:
            lines.append("\n【NSE 脚本输出】")
            for sid, out in found.scripts.items():
                lines.append(f"\n[{sid}]\n{out or '(脚本执行完成，无文本输出)'}")
        else:
            lines.append("\n（该端口未绑定 NSE 脚本输出，可在左侧添加 http-title / smb-os-discovery / default 等脚本重扫）")
        self.script_view.setPlainText("\n".join(lines))

    def _show_host_info_in_script_view(self, ip: str) -> None:
        if not self.current_report:
            return
        h = next((x for x in self.current_report.hosts if x.ip == ip), None)
        if not h:
            return
        lines = [
            f"主机 {h.ip}  {h.hostname or ''}",
            f"MAC: {h.mac or '-'}  厂商: {h.vendor or '-'}  状态: {h.status}  延迟: {h.latency_ms} ms",
            f"OS: {h.os_name or '-'}  匹配度: {h.os_accuracy}%  家族: {h.os_family}  设备类型: {h.device_type}" if h.os_accuracy is not None else f"OS: {h.os_name or '-'}  家族: {h.os_family}  设备类型: {h.device_type}",
        ]
        if h.filtered_summary:
            lines.append(f"其余端口汇总: {h.filtered_summary}")
        if h.os_evidence:
            lines.append("\n【OS / 存活证据】")
            for ev in h.os_evidence:
                lines.append(f"  • {ev}")
        if h.scripts:
            lines.append("\n【主机级 NSE 脚本输出】")
            for sid, out in h.scripts.items():
                lines.append(f"\n[{sid}]\n{out}")
        if h.ports:
            lines.append("\n提示：点击上方端口表中的端口可查看该端口的 NSE 详细输出。")
        self.script_view.setPlainText("\n".join(lines))

    # ---------------- 导入、历史、导出 ----------------
    def import_xml(self) -> None:
        from PySide6.QtWidgets import QFileDialog

        path, _ = QFileDialog.getOpenFileName(self, "导入 Nmap XML 文件", "", "Nmap XML (*.xml);;所有文件 (*.*)")
        if not path:
            return

        def work(_p, _c):
            return parse_nmap_xml(path, include_down=False)

        def done(rep: NmapReport) -> None:
            self.current_report = rep
            self.selected_host_ip = rep.hosts[0].ip if rep.hosts else ""
            self.ctx.merge_hosts_bulk(rep.hosts)
            self._render_report_views()
            self.state_pill.set_tone("ok", f"已导入 ({len(rep.hosts)} 台)")
            self.status_label.setText(f"已导入文件：{path} | {rep.summary}")
            self.right_tabs.setCurrentIndex(1)

        self.run_task(work, on_result=done, on_error=lambda m: QMessageBox.warning(self, "导入失败", m))

    def _reload_history_combo(self, select_first: bool = False) -> None:
        items = list_scan_history()[:20]
        self.history_combo.blockSignals(True)
        self.history_combo.clear()
        if not items:
            self.history_combo.addItem("暂无历史扫描记录", None)
        for meta in items:
            cmd_short = (meta.get("command") or "").split(" -oX ")[0]
            if len(cmd_short) > 44:
                cmd_short = cmd_short[:41] + "…"
            label = f"{str(meta.get('time', ''))[:19]} · {meta.get('host_count', 0)} 台 · {cmd_short}"
            self.history_combo.addItem(label, meta)
        self.history_combo.setCurrentIndex(0)
        self.history_combo.blockSignals(False)
        _ = select_first

    def load_selected_history(self) -> None:
        meta = self.history_combo.currentData()
        if not meta:
            QMessageBox.information(self, "无历史记录", "还没有保存的 Nmap 历史扫描记录。")
            return
        # 历史 XML 可能很大：解析放到后台 worker，完成后回主线程渲染
        self.state_pill.set_tone("info", "载入历史中")
        self.status_label.setText("正在后台解析历史 Nmap XML…")

        def work(_p, _c):
            return load_history_report(meta)

        def done(rep: NmapReport) -> None:
            self.current_report = rep
            self.selected_host_ip = rep.hosts[0].ip if rep.hosts else ""
            self.ctx.merge_hosts_bulk(rep.hosts)
            self._render_report_views()
            self.state_pill.set_tone("ok", f"历史记录 ({len(rep.hosts)} 台)")
            self.status_label.setText(f"已载入历史扫描：{rep.start or meta.get('time', '')}")
            self.right_tabs.setCurrentIndex(1)

        self.run_task(work, on_result=done, on_error=lambda exc: QMessageBox.warning(self, "载入历史失败", str(exc)))

    def _merge_report_to_assets(self) -> None:
        if self.current_report:
            self.ctx.merge_hosts_bulk(self.current_report.hosts)
            self.ctx.log_message.emit(f"已将 {len(self.current_report.hosts)} 台主机合并到内网主机资产库。")

    def export_report(self, fmt: str) -> None:
        if not self.current_report:
            QMessageBox.information(self, "暂无结构化报告", "请先完成一次 Nmap 扫描，或导入 Nmap XML 文件。")
            return
        filters = {
            "html": ("HTML 交互报告 (*.html)", "html"),
            "csv": ("CSV 表格 (*.csv)", "csv"),
            "xml": ("Nmap 原始 XML (*.xml)", "xml"),
            "json": ("JSON (*.json)", "json"),
            "txt": ("文本报告 (*.txt)", "txt"),
        }
        filt, ext = filters[fmt]
        path = choose_save_path(self, f"nmap_report_{time.strftime('%Y%m%d_%H%M%S')}.{ext}", filt)
        if not path:
            return
        report_snapshot = self.current_report  # 后台线程使用不可变快照，避免用户同时切换报告造成竞争
        self.export_status.setText("正在后台生成报告…")

        def done(out) -> None:
            self.export_status.setText(f"已导出：{out.name}")
            self.ctx.log_message.emit(f"已导出 Nmap 报告：{out}")
            if fmt == "html":
                webbrowser.open(Path(out).as_uri())

        def err(msg: str) -> None:
            self.export_status.setText("导出失败")
            QMessageBox.warning(self, "导出失败", msg)

        self.run_export_async(lambda: export_nmap_report(report_snapshot, path, fmt), label="导出 Nmap 报告", on_success=done, on_error=err)

    def _save_console_txt(self) -> None:
        p = self.console.save_to_file(f"nmap_console_{time.strftime('%Y%m%d_%H%M%S')}.txt")
        if p:
            self.ctx.log_message.emit(f"已保存终端输出：{p}")


def format_hms(seconds: float) -> str:
    s = max(0, int(seconds))
    return f"{s // 3600:02d}:{(s % 3600) // 60:02d}:{s % 60:02d}"
