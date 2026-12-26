from __future__ import annotations

import time

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ...models import HostInfo, PortInfo
from ...openvas_client import OpenVasConnectionParams, fetch_gvm_capabilities
from ...utils import is_local_or_private_ip, parse_port_spec, parse_targets, resolve_ipv4
from ...vuln_scan import (
    VulnScanOptions,
    ensure_nuclei_templates,
    find_fscan,
    find_nuclei,
    run_multi_vuln_scan,
)
from ...i18n import tr as _tr
from ..base_page import BasePage, safe_running
from ..finding_widgets import FindingBrowserWidget
from ..widgets import Card, CollapsibleSection, ConsoleWidget, EngineCard, make_button, make_check

ENGINE_META = [
    ("nse", "Nmap 安全 NSE"),
    ("baseline", "原生基线/TLS"),
    ("nuclei", "Nuclei 模板引擎"),
    ("fscan", "fscan 2.2.4"),
    ("vulners", "vulners 在线库"),
    ("openvas", "OpenVAS / GVM"),
]

# 界面卡片展示顺序：4 个本地默认引擎在前，远程 OpenVAS 与在线 vulners 在后
_ENGINE_CARD_SPECS = [
    ("nse", "Nmap NSE", "安全漏洞脚本 · 纯离线", True, "Nmap 安全漏洞 NSE：筛选本地 vuln 类脚本并剔除 dos/exploit/brute/external 及慢连接脚本，分块边扫边出结果。"),
    ("baseline", "原生基线", "未授权 · TLS · HTTP 审计", True, "自研原生基线审计：裸 Socket 直连（绕过系统代理），只读验证未授权服务、证书与弱协议、HTTP 安全头与 TRACE 回显。"),
    ("nuclei", "Nuclei", "智能模板匹配 · 限速运行", True, "Nuclei 3.11.1 开源引擎：默认 -as 按技术栈匹配模板，排除 dos/fuzz/intrusive 标签，禁用自动更新与外带回调。"),
    ("fscan", "fscan", "强制禁爆破 · 禁 Redis 利用", True, "fscan 2.2.4 安全封装：强制 -nobr -noredis，硬拦截写入/凭据/持久化参数，独立临时目录输出 JSON。"),
    ("openvas", "OpenVAS", "GMP 远程联动 · 点击展开", False, "OpenVAS/GVM 服务器联动（python-gvm GMP 协议）：勾选后下方展开连接参数；密码仅存内存绝不落盘。"),
    ("vulners", "vulners", "在线版本库 · 外发版本号", False, "vulners 在线 CVE 关联（默认关闭）：会把 Nmap 识别出的服务产品与版本号发给第三方 vulners.com，启动前会二次确认。"),
]


class VulnScanPage(BasePage):
    """多工具漏洞扫描页：顶部紧凑范围与引擎一体卡 + 折叠高级参数 + 固定底栏 + 大面积风险结果区。"""

    page_title = "多工具漏洞扫描"
    page_subtitle = "多引擎并行联合检测与跨工具交叉去重 · 结果自动汇入情报池"

    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, parent)
        self._worker = None
        self._tpl_worker = None
        self._log_buffer: list[str] = []
        self._scan_started = 0.0

        self.log_flush_timer = QTimer(self)
        self.log_flush_timer.setInterval(180)
        self.log_flush_timer.timeout.connect(self._flush_logs)
        self.elapsed_timer = QTimer(self)
        self.elapsed_timer.setInterval(1000)
        self.elapsed_timer.timeout.connect(self._tick_elapsed)

        # ---------- 1. 顶部参数卡（无 GroupBox 套娃，无需滚动即可看到全部核心选项与引擎卡） ----------
        cfg_card = Card()
        cfg_card.body.setContentsMargins(14, 11, 14, 9)
        cfg_card.body.setSpacing(9)

        # 第一行：扫描范围与目标输入
        srow = QHBoxLayout()
        srow.setSpacing(8)
        self.scope_mode_combo = QComboBox()
        self.scope_mode_combo.addItem("自动：情报库在线主机", "assets")
        self.scope_mode_combo.addItem("手动：仅指定目标", "custom")
        self.scope_mode_combo.setFixedWidth(176)
        srow.addWidget(self.scope_mode_combo)

        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("目标 IP / 网段（自动模式下可留空表示仅扫情报库；也可在此补充额外 IP/CIDR）")
        srow.addWidget(self.target_edit, 1)

        port_lbl = QLabel("附加端口")
        port_lbl.setProperty("kind", "muted")
        srow.addWidget(port_lbl)
        self.ports_extra_edit = QLineEdit()
        self.ports_extra_edit.setPlaceholderText("如 80,443,8080（可空）")
        self.ports_extra_edit.setFixedWidth(165)
        srow.addWidget(self.ports_extra_edit)
        cfg_card.body.addLayout(srow)

        self.scope_info_label = QLabel("")
        self.scope_info_label.setProperty("kind", "muted")
        self.scope_mode_combo.currentIndexChanged.connect(lambda _: self._refresh_scope_info())
        self.include_passive_cb = make_check("含 ARP 被动邻居", False, "默认只扫主动确认在线的设备；勾选后连同 ARP 缓存被动邻居线索一起扫描")
        srow.addWidget(self.include_passive_cb)
        self.include_passive_cb.toggled.connect(self._refresh_scope_info)
        self.ctx.intel_changed.connect(self._refresh_scope_info)

        # 第二行：6 张可勾选引擎一体卡（合并原“引擎复选框区”与“引擎进度卡区”，消除重复信息）
        self.eng_cbs = {}
        self.engine_card_widgets: dict[str, EngineCard] = {}
        eng_row = QHBoxLayout()
        eng_row.setSpacing(7)
        for key, short_title, desc, checked, tip in _ENGINE_CARD_SPECS:
            cb = make_check(short_title, checked)
            cb.setToolTip(tip)
            self.eng_cbs[key] = cb
            card = EngineCard(cb, short_title, desc)
            card.setToolTip(tip)
            self.engine_card_widgets[key] = card
            eng_row.addWidget(card, 1)
        cfg_card.body.addLayout(eng_row)
        self.engine_cards = {
            key: (card, card.status_pill, card.progress_bar, card.msg_label)
            for key, card in self.engine_card_widgets.items()
        }

        # OpenVAS 连接参数条：仅在勾选 OpenVAS 引擎时整体显示，平时完全不占空间
        ov_box = QFrame()
        ov_box.setObjectName("InnerBox")
        ov_box_lay = QVBoxLayout(ov_box)
        ov_box_lay.setContentsMargins(10, 7, 10, 8)
        ov_box_lay.setSpacing(6)
        self.ov_box = ov_box
        # 兼容既有引用：self.ov_content 直接指向整个 OpenVAS 容器，隐藏时连同外框一起收起
        self.ov_content = ov_box

        ov1 = QHBoxLayout()
        ov1.setSpacing(6)
        ov1.addWidget(QLabel("GVM 地址"))
        self.ov_host = QLineEdit(ctx.settings.get("openvas_host", ""))
        self.ov_host.setPlaceholderText("如 192.168.1.50（运行 gvmd）")
        self.ov_host.setFixedWidth(185)
        ov1.addWidget(self.ov_host)
        ov1.addWidget(QLabel("端口"))
        self.ov_port = QSpinBox()
        self.ov_port.setRange(1, 65535)
        self.ov_port.setValue(int(ctx.settings.get("openvas_port", 9390)))
        self.ov_port.setFixedWidth(82)
        ov1.addWidget(self.ov_port)
        ov1.addWidget(QLabel("账号"))
        self.ov_user = QLineEdit(ctx.settings.get("openvas_username", ""))
        self.ov_user.setFixedWidth(115)
        ov1.addWidget(self.ov_user)
        ov1.addWidget(QLabel("密码"))
        self.ov_pass = QLineEdit()
        self.ov_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.ov_pass.setPlaceholderText("仅内存使用，不落盘")
        self.ov_pass.setFixedWidth(150)
        ov1.addWidget(self.ov_pass)
        self.ov_test_btn = make_button("测试连接并拉取配置", "", "refresh", self.test_openvas_connection)
        ov1.addWidget(self.ov_test_btn)
        ov1.addWidget(make_button("使用说明", "ghost", on_click=self.show_openvas_help))
        ov1.addStretch(1)
        ov_box_lay.addLayout(ov1)

        ov2 = QHBoxLayout()
        ov2.setSpacing(6)
        ov2.addWidget(QLabel("扫描配置"))
        self.ov_config_combo = QComboBox()
        self.ov_config_combo.setEditable(True)
        self.ov_config_combo.setMinimumWidth(210)
        self.ov_config_combo.lineEdit().setPlaceholderText("留空自动选 Full and fast")
        ov2.addWidget(self.ov_config_combo)
        ov2.addWidget(QLabel("远端目标"))
        self.ov_target_combo = QComboBox()
        self.ov_target_combo.addItem("自动为本次主机新建目标", "")
        self.ov_target_combo.setMinimumWidth(180)
        ov2.addWidget(self.ov_target_combo)
        self.ov_cleanup_cb = make_check("完成后清理临时任务", False)
        ov2.addWidget(self.ov_cleanup_cb)
        self.ov_conn_status = QLabel("未连接（也可直接点下方“导入报告”导入 GSA 导出的 XML）")
        self.ov_conn_status.setProperty("kind", "muted")
        self.ov_conn_status.setStyleSheet("font-size: 11px;")
        ov2.addWidget(self.ov_conn_status, 1)
        ov_box_lay.addLayout(ov2)
        self.ov_content.setVisible(self.eng_cbs["openvas"].isChecked())
        self.eng_cbs["openvas"].toggled.connect(self._on_openvas_engine_toggled)
        cfg_card.body.addWidget(ov_box)

        # 第三行：高级参数折叠区（默认收起，摘要行展示当前配置与工具就绪状态）
        self.adv_section = CollapsibleSection("高级参数与工具状态", expanded=False)
        adv = self.adv_section

        r1 = QHBoxLayout()
        r1.setSpacing(7)
        lbl_nse = QLabel("NSE 脚本集")
        lbl_nse.setProperty("kind", "muted")
        r1.addWidget(lbl_nse)
        self.nse_profile_combo = QComboBox()
        self.nse_profile_combo.addItem("精选快速安全集", False)
        self.nse_profile_combo.addItem("全部离线安全集（含慢脚本）", True)
        r1.addWidget(self.nse_profile_combo)
        self.nse_light_cb = make_check("轻量服务识别 --version-light", True)
        r1.addWidget(self.nse_light_cb)
        r1.addSpacing(14)

        lbl_nu = QLabel("Nuclei 范围")
        lbl_nu.setProperty("kind", "muted")
        r1.addWidget(lbl_nu)
        self.nuclei_profile_combo = QComboBox()
        self.nuclei_profile_combo.addItem("智能匹配 (-as)", "auto")
        self.nuclei_profile_combo.addItem("仅高危与严重 CVE", "cve_critical")
        self.nuclei_profile_combo.addItem("暴露面与配置风险", "exposure")
        self.nuclei_profile_combo.addItem("自定义标签", "custom")
        self.nuclei_profile_combo.currentIndexChanged.connect(self._toggle_nuclei_tags)
        r1.addWidget(self.nuclei_profile_combo)
        self.nuclei_tags_edit = QLineEdit()
        self.nuclei_tags_edit.setPlaceholderText("如 cve,exposure")
        self.nuclei_tags_edit.setFixedWidth(125)
        r1.addWidget(self.nuclei_tags_edit)
        lbl_rate = QLabel("速率/s")
        lbl_rate.setProperty("kind", "muted")
        r1.addWidget(lbl_rate)
        self.nuclei_rate_spin = QSpinBox()
        self.nuclei_rate_spin.setRange(10, 1000)
        self.nuclei_rate_spin.setValue(100)
        r1.addWidget(self.nuclei_rate_spin)
        self.interactsh_cb = make_check("外带回调 Interactsh", False, "默认关闭 (-ni)，不向公网 OAST 服务器发起盲打回调；开启可提升部分盲打漏洞检出，但目标会联系第三方 OAST 服务器")
        r1.addWidget(self.interactsh_cb)
        r1.addStretch(1)
        adv.add_layout(r1)
        self._toggle_nuclei_tags()

        r2 = QHBoxLayout()
        r2.setSpacing(7)
        lbl_fs = QLabel("fscan 模式")
        lbl_fs.setProperty("kind", "muted")
        r2.addWidget(lbl_fs)
        self.fscan_profile_combo = QComboBox()
        self.fscan_profile_combo.addItem("Web PoC 探测（禁爆破+禁利用）", "safe_poc")
        self.fscan_profile_combo.addItem("仅服务端口识别 (-nopoc)", "service_only")
        self.fscan_profile_combo.addItem("全量 PoC (-full，需确认)", "all_poc")
        self.fscan_profile_combo.addItem("仅 ICMP 存活探测", "icmp_only")
        r2.addWidget(self.fscan_profile_combo)
        lbl_gt = QLabel("全局超时")
        lbl_gt.setProperty("kind", "muted")
        r2.addWidget(lbl_gt)
        self.fscan_timeout_spin = QSpinBox()
        self.fscan_timeout_spin.setRange(30, 1800)
        self.fscan_timeout_spin.setValue(180)
        self.fscan_timeout_spin.setSuffix(" s")
        r2.addWidget(self.fscan_timeout_spin)
        lbl_ex = QLabel("附加参数")
        lbl_ex.setProperty("kind", "muted")
        r2.addWidget(lbl_ex)
        self.fscan_extra_edit = QLineEdit()
        self.fscan_extra_edit.setPlaceholderText("可选，安全锁(-nobr/-noredis)不可关闭，写入/爆破参数会被硬拦截")
        r2.addWidget(self.fscan_extra_edit, 1)
        adv.add_layout(r2)

        r3 = QHBoxLayout()
        r3.setSpacing(8)
        self.lbl_tools_status = QLabel("")
        self.lbl_tools_status.setProperty("kind", "muted")
        self.lbl_tools_status.setStyleSheet("font-size: 11px;")
        r3.addWidget(self.lbl_tools_status, 1)
        r3.addWidget(make_button("更新官方模板库", "ghost", "download", self.update_templates_online))
        r3.addWidget(make_button("配置 Nuclei/fscan 路径", "ghost", on_click=self.configure_tool_paths))
        adv.add_layout(r3)

        cfg_card.body.addWidget(adv)

        # 范围信息不再单独占一行，合并到下方固定操作栏的就绪提示中展示
        self.scope_info_label.setParent(cfg_card)
        self.scope_info_label.setVisible(False)
        self._scan_finished_once = False
        self.root.addWidget(cfg_card, 0)

        # ---------- 2. 固定单行操作栏：唯一主按钮 + 进度 + 弱辅助按钮，不放进任何滚动区 ----------
        exec_card = Card()
        exec_card.body.setContentsMargins(12, 8, 12, 8)
        exec_card.body.setSpacing(0)
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self.start_btn = make_button("开始漏洞扫描", "primary", "shield", self.start_scan)
        self.stop_btn = make_button("停止", "danger", "stop", self.stop_scan)
        self.stop_btn.setEnabled(False)
        btn_row.addWidget(self.start_btn)
        btn_row.addWidget(self.stop_btn)

        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(14)
        btn_row.addWidget(self.progress_bar, 1)

        self.progress_label = QLabel("就绪。勾选上方引擎后点击开始，默认自动使用情报库在线主机。")
        self.progress_label.setProperty("kind", "muted")
        self.progress_label.setStyleSheet("font-size: 11px;")
        self.progress_label.setMinimumWidth(120)
        self.progress_label.setToolTip(self.progress_label.text())
        btn_row.addWidget(self.progress_label, 2)

        btn_row.addWidget(make_button("导入报告", "ghost", "folder", self.import_reports))
        btn_row.addWidget(make_button("风险台账 →", "ghost", on_click=lambda: self.ctx.navigate_requested.emit("intel")))
        exec_card.body.addLayout(btn_row)
        self.root.addWidget(exec_card, 0)

        # ---------- 3. 下方结果主体区：风险列表（默认主角）+ 实时终端 ----------
        self.tabs = QTabWidget()
        self.tabs.setMinimumHeight(230)
        self.fbrowser = FindingBrowserWidget(self.ctx)
        self.tabs.addTab(self.fbrowser, "漏洞风险结果（跨工具去重）")
        self.console = ConsoleWidget("多引擎实时输出")
        self.tabs.addTab(self.console, "实时运行终端")
        self.root.addWidget(self.tabs, 1)

        # 高级选项变化时同步折叠摘要
        for w in (self.nse_profile_combo, self.nuclei_profile_combo, self.fscan_profile_combo):
            w.currentIndexChanged.connect(self._update_adv_summary)
        self.nse_light_cb.toggled.connect(self._update_adv_summary)
        self.interactsh_cb.toggled.connect(self._update_adv_summary)
        for cb in self.eng_cbs.values():
            cb.toggled.connect(self._update_adv_summary)

        self._refresh_tool_pills()
        self._refresh_scope_info()
        self.ctx.environment_changed.connect(self._refresh_tool_pills)
        # 模板统计/环境探测后台完成后刷新工具状态行（走同一函数，未变化时只更新文字，不触发后台重算）
        self.ctx.env_probe_changed.connect(self._refresh_tool_pills)

    # ---------------- 工具状态、摘要与范围刷新 ----------------

    def _set_progress_text(self, text: str) -> None:
        """在单行固定高度内显示进度文字：超长部分按当前宽度省略，完整内容放入悬浮提示，防止挤压布局。"""

        self.progress_label.setToolTip(text)
        self._progress_raw_text = text
        width = max(120, self.progress_label.width())
        from ...i18n import tr as _tr

        # 先翻译再省略：避免先按中文截断后带“…”导致模板无法命中
        elided = self.progress_label.fontMetrics().elidedText(_tr(text), Qt.TextElideMode.ElideRight, width)
        self.progress_label.setText(elided)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        if hasattr(self, "_progress_raw_text"):
            self._set_progress_text(self._progress_raw_text)

    def _update_adv_summary(self) -> None:
        """高级参数折叠时，用一行摘要说明当前策略（避免用户看不到被收起的配置）。"""

        nse_txt = "NSE 全量安全集" if self.nse_profile_combo.currentData() else "NSE 精选集"
        nu_map = {"auto": "智能匹配", "cve_critical": "高危 CVE", "exposure": "暴露面", "custom": "自定义标签"}
        nu_txt = f"Nuclei {nu_map.get(self.nuclei_profile_combo.currentData(), '智能匹配')}"
        fs_map = {"safe_poc": "安全 PoC", "service_only": "纯服务识别", "all_poc": "全量 PoC", "icmp_only": "ICMP 存活"}
        fs_txt = f"fscan {fs_map.get(self.fscan_profile_combo.currentData(), '安全 PoC')}"
        ext_txt = "外带已开启" if self.interactsh_cb.isChecked() else "禁外带回调"
        eng_n = sum(1 for cb in self.eng_cbs.values() if cb.isChecked())
        # 拼接摘要整串不在词典中，逐个片段显式翻译后再组装
        self.adv_section.set_summary(_tr("已启用 {}/6 引擎 · {} · {} · {} · {}").format(eng_n, _tr(nse_txt), _tr(nu_txt), _tr(fs_txt), _tr(ext_txt)))

    def _refresh_tool_pills(self) -> None:
        """刷新工具就绪状态：不再画 4 个彩色胶囊，合并为一行简洁文字放进高级折叠区，并同步折叠摘要。"""

        nmap = self.ctx.nmap_path
        nexe = find_nuclei(self.ctx.settings.get("nuclei_path", ""))
        fexe = find_fscan(self.ctx.settings.get("fscan_path", ""))
        # 模板数量需递归扫描 1.4 万个 yaml（实测 270ms+）：主线程只读后台缓存，未就绪时后台统计并在完成后经 env_probe_changed 自动补刷
        tpl_info = self.ctx.get_nuclei_templates_cached()
        if tpl_info is None:
            tpl_txt = "官方模板统计中…"
        else:
            _tdir, tcnt = tpl_info
            tpl_txt = _tr("官方模板 {} 个").format(f"{tcnt:,}") if tcnt >= 500 else _tr("模板未解压（运行时自动解压/下载）")
        parts = [
            f"Nmap {'✓' if nmap else _tr('✗ 未找到')}",
            f"Nuclei {'✓' if nexe else _tr('✗ 未找到')}",
            f"fscan {'✓' if fexe else _tr('✗ 未找到')}",
            tpl_txt,
        ]
        self.lbl_tools_status.setText(_tr("工具状态：") + "   ·   ".join(parts))
        self.lbl_tools_status.setToolTip(
            f"Nmap：{nmap or '未找到'}\nNuclei：{nexe or '未找到'}\nfscan：{fexe or '未找到'}"
        )
        self._update_adv_summary()

    def _refresh_scope_info(self) -> None:
        devs = self.ctx.intel.list_devices()
        up_n = sum(1 for d in devs if d["status"] == "up")
        pas_n = len(devs) - up_n
        self.scope_info_label.setText(f"情报库可用目标：{up_n} 台在线确认 · {pas_n} 台被动线索")
        # 只在尚未跑过扫描且空闲时更新底栏就绪提示，避免 intel_changed 覆盖刚完成的扫描总结
        if self.start_btn.isEnabled() and not getattr(self, "_scan_finished_once", False):
            self._set_progress_text(f"就绪：情报库有 {up_n} 台在线确认主机可用于自动扫描（另有 {pas_n} 台被动线索）")

    def _on_openvas_engine_toggled(self, checked: bool) -> None:
        # self.ov_content 即 OpenVAS 外框 ov_box 本体，直接整框显隐，不留空标题条
        self.ov_content.setVisible(checked)
        self.ov_content.updateGeometry()
        parent = self.ov_content.parentWidget()
        if parent is not None:
            parent.updateGeometry()

    def _toggle_nuclei_tags(self) -> None:
        is_custom = self.nuclei_profile_combo.currentData() == "custom"
        self.nuclei_tags_edit.setEnabled(is_custom)
        self.nuclei_tags_edit.setVisible(is_custom)

    def _tick_elapsed(self) -> None:
        el = time.time() - self._scan_started
        self.pill_scope_elapsed = getattr(self, "pill_scope_elapsed", None)
        self.progress_label.setToolTip(f"已运行 {int(el)} 秒")

    def _flush_logs(self) -> None:
        if self._log_buffer:
            batch = self._log_buffer[:800]
            self._log_buffer = self._log_buffer[800:]
            self.console.append_lines(batch)

    # ---------------- 外部联动入口 ----------------

    def configure_external(self, target_spec: str = "", auto_start: bool = False) -> None:
        if target_spec:
            self.target_edit.setText(target_spec)
            self.scope_mode_combo.setCurrentIndex(1)  # custom，仅扫指定目标而不是整个资产库
        if auto_start:
            QTimer.singleShot(140, self.start_scan)

    # ---------------- OpenVAS 交互 ----------------

    def _openvas_params(self, require_password: bool = True) -> OpenVasConnectionParams:
        host = self.ov_host.text().strip()
        user = self.ov_user.text().strip()
        pw = self.ov_pass.text()
        if require_password and (not host or not user or not pw):
            raise ValueError("请填写 OpenVAS/GVM 服务器地址、用户名和密码。")
        return OpenVasConnectionParams(host=host, port=self.ov_port.value(), username=user, password=pw, timeout_sec=30)

    def test_openvas_connection(self) -> None:
        try:
            params = self._openvas_params(require_password=True)
        except ValueError as exc:
            QMessageBox.warning(self, "连接参数不完整", str(exc))
            return
        self.ov_test_btn.setEnabled(False)
        self.ov_conn_status.setText("正在连接并拉取 GVM 扫描配置…")

        def work(prog, _cancel):
            return fetch_gvm_capabilities(params, progress_cb=prog)

        def done(res: dict) -> None:
            self.ov_test_btn.setEnabled(True)
            self.ov_config_combo.clear()
            for c in res.get("configs", []):
                if c.get("id"):
                    self.ov_config_combo.addItem(c["name"], c["id"])
            self.ov_config_combo.setCurrentIndex(-1)
            self.ov_target_combo.clear()
            self.ov_target_combo.addItem("自动为本次主机新建目标", "")
            for t in res.get("targets", []):
                self.ov_target_combo.addItem(f"{t['name']} ({t.get('hosts', '')[:30]})", t["id"])
            self.ov_conn_status.setText(
                f"连接成功（GMP {res.get('gmp_version', '')}）：扫描配置 {len(res.get('configs', []))} 项，已有目标 {len(res.get('targets', []))} 项。"
            )
            self.ov_conn_status.setStyleSheet("color: #4ade80;")

        def err(msg: str) -> None:
            self.ov_test_btn.setEnabled(True)
            self.ov_conn_status.setText(f"连接失败：{msg[:120]}")
            self.ov_conn_status.setStyleSheet("color: #f87171;")
            QMessageBox.warning(self, "OpenVAS 连接失败", f"无法连接或认证到 OpenVAS/GVM 服务器：\n{msg}\n\n请确认：\n1. gvmd 已运行并开放 GMP TCP 端口（默认 9390）；\n2. 本机到该端口网络可达；\n3. 账号密码正确（OpenVAS Feed 未同步完成时部分配置列表可能为空）。")

        self.run_task(work, on_result=done, on_progress=lambda p, m: self.ov_conn_status.setText(m), on_error=err)

    def show_openvas_help(self) -> None:
        QMessageBox.information(
            self,
            "OpenVAS / GVM 集成说明",
            "OpenVAS（Greenbone）是服务端漏洞管理平台，由 gvmd、扫描器和漏洞库组成，通常运行在 Linux、Docker 或虚拟机中。\n\n"
            "方式一：在线 GMP 联合扫描\n"
            "• 填写运行 gvmd 的服务器地址与 GMP 端口（默认 TCP 9390，需在服务器防火墙放行）；\n"
            "• 点击“测试连接并拉取配置”读取远端 Scan Config；不选配置时默认优先选 Full and fast；\n"
            "• 勾选上方 OpenVAS 引擎后，可与其他本地引擎（Nmap/Nuclei/fscan/原生）一起并发执行，结果自动合并。\n"
            "• 密码只保存在内存中，绝不写入 settings.json 或日志。\n\n"
            "方式二：导入 GSA 导出的 XML 报告（推荐离线汇总）\n"
            "• 在 OpenVAS Web 界面（GSA）打开报告 -> 下载/导出 -> 格式选择 XML；\n"
            "• 回到本页点击【导入外部扫描报告】选择该 XML 文件；\n"
            "• 程序自动解析 NVT 名称、CVSS/威胁等级、CVE、端口、描述与修复建议，与本地扫描结果交叉合并。\n\n"
            "官方容器部署文档：https://greenbone.github.io/docs/latest/ ",
        )

    def configure_tool_paths(self) -> None:
        # 简单的路径设置对话框
        from PySide6.QtWidgets import QDialog, QDialogButtonBox, QFormLayout

        dlg = QDialog(self)
        dlg.setWindowTitle("外部工具路径配置")
        dlg.resize(680, 220)
        form = QFormLayout(dlg)
        ne = QLineEdit(self.ctx.settings.get("nuclei_path", ""))
        ne.setPlaceholderText(find_nuclei() or "留空自动查找随包/内置路径")
        fe = QLineEdit(self.ctx.settings.get("fscan_path", ""))
        fe.setPlaceholderText(find_fscan() or "留空自动查找随包/内置路径")
        form.addRow("nuclei.exe 路径：", ne)
        form.addRow("fscan.exe 路径：", fe)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(dlg.accept)
        bb.rejected.connect(dlg.reject)
        form.addRow(bb)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.ctx.settings["nuclei_path"] = ne.text().strip()
            self.ctx.settings["fscan_path"] = fe.text().strip()
            self.ctx.save_settings()
            # 工具路径可能变化，让模板统计后台重算（其余状态立即刷新）
            self.ctx.get_nuclei_templates_cached(force=True)
            self._refresh_tool_pills()

    def update_templates_online(self) -> None:
        from ..base_page import safe_running

        if safe_running(self._tpl_worker):
            QMessageBox.information(self, "模板任务进行中", "模板库更新任务正在运行，请稍候。")
            return
        self._set_progress_text("正在从 ProjectDiscovery 官方获取最新模板库…")

        def work(prog, cancel):
            return ensure_nuclei_templates(progress_cb=prog, cancel_event=cancel, force_online=True)

        def _after_tpl(res) -> None:
            # 模板目录已变化，强制让缓存失效并在后台重算模板数量
            self.ctx.get_nuclei_templates_cached(force=True)
            self._refresh_tool_pills()
            self._set_progress_text(f"官方模板库已更新：{res[1]:,} 个模板（{res[0]}）")

        self._tpl_worker = self.run_task(
            work,
            on_result=_after_tpl,
            on_progress=lambda p, m: (self.progress_bar.setValue(p), self._set_progress_text(m)),
            on_error=lambda m: QMessageBox.warning(self, "模板更新失败", m),
        )

    # ---------------- 导入报告 ----------------

    def import_reports(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(
            self, "导入漏洞扫描报告（可多选）", "",
            "扫描报告 (*.xml *.json);;Nmap/OpenVAS XML (*.xml);;fscan JSON (*.json);;所有文件 (*.*)",
        )
        if not files:
            return

        def work(prog, _c):
            ok_list, err_list = [], []
            for i, fp in enumerate(files):
                prog(int(i / len(files) * 95), f"正在解析导入报告：{fp}")
                try:
                    r = self.ctx.intel.import_report_file(fp, source_kind="manual_vuln_import", save=False)
                    ok_list.append(r["label"])
                except Exception as exc:
                    err_list.append(f"{fp}: {exc}")
            self.ctx.intel.flush()
            return ok_list, err_list

        def done(res) -> None:
            ok_list, err_list = res
            self.ctx.schedule_intel_signal()
            self.ctx.intel_changed.emit()
            self.fbrowser.reload()
            msg = f"成功导入 {len(ok_list)} 个报告文件，发现已合并入统一风险台账。"
            if ok_list:
                msg += "\n\n" + "\n".join(ok_list[:8])
            if err_list:
                msg += f"\n\n失败/跳过 {len(err_list)} 个：\n" + "\n".join(err_list[:4])
            QMessageBox.information(self, "报告导入结果", msg)
            self.ctx.log_message.emit(f"外部扫描报告导入完成：成功 {len(ok_list)} 个。")

        self.run_task(work, on_result=done, on_progress=lambda p, m: self._set_progress_text(m), on_error=lambda m: QMessageBox.warning(self, "导入失败", m))

    # ---------------- 扫描执行 ----------------

    def _collect_scope(self) -> tuple[dict[str, list[int]], dict[str, list[PortInfo]]]:
        targets_ports: dict[str, set[int]] = {}
        port_objects: dict[str, list[PortInfo]] = {}
        mode = self.scope_mode_combo.currentData()
        extra_ports: set[int] = set()
        ptxt = self.ports_extra_edit.text().strip()
        if ptxt:
            extra_ports = set(parse_port_spec(ptxt, max_ports=2000))

        if mode == "assets":
            for d in self.ctx.intel.list_devices():
                if d["status"] != "up" and not self.include_passive_cb.isChecked():
                    continue
                ip = d["ip"]
                targets_ports.setdefault(ip, set()).update(d["open_ports"])
                hi = self.ctx.intel.get_host_info(ip)
                if hi:
                    port_objects[ip] = list(hi.ports)

        ttext = self.target_edit.text().strip()
        if ttext:
            parsed = parse_targets(ttext, max_hosts=256)
            for item in parsed:
                ip = resolve_ipv4(item)
                targets_ports.setdefault(ip, set())
                hi = self.ctx.intel.get_host_info(ip) or (self.ctx.hosts.get(ip))
                if hi:
                    # 若用户没给额外端口则顺带把已知开放端口一并加入
                    for op in hi.ports:
                        if op.state.startswith("open"):
                            targets_ports[ip].add(op.port)
                            port_objects.setdefault(ip, list(hi.ports)).append(op)

        if mode == "custom" and not targets_ports:
            raise ValueError("已选择“仅手动指定目标”，请在目标输入框中填写 IP 或网段。")
        if not targets_ports:
            raise ValueError("没有可扫描的目标：情报库暂无在线主机，请先在“内网主机发现”扫描，或在上方手动填写目标。")
        if len(targets_ports) > 256:
            raise ValueError(f"本次漏洞扫描目标 {len(targets_ports)} 台超过单次上限 256 台，请分批扫描。")

        final_ports = {ip: sorted(ps | extra_ports) for ip, ps in targets_ports.items()}
        # 合并重复 port_objects
        clean_po: dict[str, list[PortInfo]] = {}
        for ip, plist in port_objects.items():
            by_key = {}
            for p in plist:
                if p.port in final_ports.get(ip, []):
                    by_key[p.port] = p
            clean_po[ip] = list(by_key.values())
        return final_ports, clean_po

    def start_scan(self) -> None:
        if safe_running(self._worker):
            QMessageBox.information(self, "任务运行中", "当前多工具漏洞扫描尚未结束，可先点击停止。")
            return
        try:
            targets_ports, port_objects = self._collect_scope()
        except ValueError as exc:
            QMessageBox.warning(self, "扫描范围错误", str(exc))
            return

        # 安全与合规确认
        if not self.ctx.require_authorization(self):
            return
        confirm_msgs: list[str] = []
        public_like = [ip for ip in targets_ports if not is_local_or_private_ip(ip)]
        if public_like:
            confirm_msgs.append(f"包含非公网保留段地址（示例 {', '.join(public_like[:4])}），请确认已获授权。")
        if self.eng_cbs["vulners"].isChecked():
            confirm_msgs.append("勾选了 vulners 在线库：会把服务产品/版本号发送到第三方 vulners.com 查询 CVE。")
        if self.interactsh_cb.isChecked() and self.eng_cbs["nuclei"].isChecked():
            confirm_msgs.append("Nuclei 外带回调 Interactsh 已开启：目标可能向第三方 OAST 服务器发起外连验证请求。")
        if self.fscan_profile_combo.currentData() == "all_poc" and self.eng_cbs["fscan"].isChecked():
            confirm_msgs.append("fscan 全量 PoC (-full) 会发送大量测试载荷，耗时较长且可能影响脆弱设备。")
        if len(targets_ports) >= 24:
            confirm_msgs.append(f"本次涉及 {len(targets_ports)} 台设备多工具联合扫描，网络与目标负载较高，建议确认设备承载能力。")
        if confirm_msgs and not self.ctx.confirm_risk(self, "漏洞扫描执行前确认", confirm_msgs):
            return

        use_openvas = self.eng_cbs["openvas"].isChecked()
        ov_params = OpenVasConnectionParams()
        if use_openvas:
            try:
                ov_params = self._openvas_params(require_password=True)
            except ValueError as exc:
                QMessageBox.warning(self, "OpenVAS 参数不完整", str(exc))
                return
            # 仅保存非敏感字段，密码绝不写入 settings
            self.ctx.settings["openvas_host"] = ov_params.host
            self.ctx.settings["openvas_port"] = ov_params.port
            self.ctx.settings["openvas_username"] = ov_params.username
            self.ctx.settings["openvas_password"] = ""  # 防御性清除历史版本可能写入的键
            # 仅落盘 settings.json（保留本机 OpenVAS 非敏感参数），放到后台线程避免主线程写盘
            self.ctx.persist_settings_async()

        cfg_id, cfg_name = self._ov_config_selection()
        options = VulnScanOptions(
            use_nse=self.eng_cbs["nse"].isChecked(),
            use_baseline=self.eng_cbs["baseline"].isChecked(),
            use_nuclei=self.eng_cbs["nuclei"].isChecked(),
            use_fscan=self.eng_cbs["fscan"].isChecked(),
            use_vulners=self.eng_cbs["vulners"].isChecked(),
            use_openvas=use_openvas,
            nse_full_safe_set=bool(self.nse_profile_combo.currentData()),
            nse_deep_service=not self.nse_light_cb.isChecked(),
            nuclei_profile=self.nuclei_profile_combo.currentData() or "auto",
            nuclei_tags=self.nuclei_tags_edit.text(),
            nuclei_rate_limit=self.nuclei_rate_spin.value(),
            nuclei_allow_interactsh=self.interactsh_cb.isChecked(),
            fscan_profile=self.fscan_profile_combo.currentData() or "safe_poc",
            fscan_global_timeout=self.fscan_timeout_spin.value(),
            fscan_extra_args=self.fscan_extra_edit.text(),
            nmap_path=self.ctx.nmap_path,
            nuclei_path=self.ctx.settings.get("nuclei_path", ""),
            fscan_path=self.ctx.settings.get("fscan_path", ""),
            openvas_params=ov_params,
            openvas_config_id=cfg_id,
            openvas_config_name=cfg_name,
            openvas_target_id=str(self.ov_target_combo.currentData() or ""),
        )

        # 初始化引擎一体卡状态，并在运行期间锁定勾选防止“改了勾选但本次扫描没生效”的误解
        for key, (box, pill, bar, msg) in self.engine_cards.items():
            enabled = options_flag(options, key)
            pill.set_tone("muted" if not enabled else "info", "未启用" if not enabled else "排队中")
            bar.setValue(0)
            msg.setText("—" if enabled else "未参与本次")
            self.eng_cbs[key].setEnabled(False)

        self.console.clear()
        self._log_buffer.clear()
        self.progress_bar.setValue(0)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self._scan_started = time.time()
        self.elapsed_timer.start()
        self.log_flush_timer.start()
        self.tabs.setCurrentIndex(0)
        self._set_progress_text(f"正在对 {len(targets_ports)} 台主机并发执行多工具漏洞扫描…")

        def job(prog, cancel, emit):
            return run_multi_vuln_scan(
                targets_ports,
                options,
                progress_cb=prog,
                cancel_event=cancel,
                on_finding=lambda f: emit({"kind": "finding", "data": f}),
                on_engine_status=lambda k, p, s, m: emit({"kind": "engine", "key": k, "pct": p, "status": s, "msg": m}),
                on_log=lambda l: emit({"kind": "log", "line": l}),
                port_objects=port_objects,
            )

        self._worker = self.run_task(
            job,
            on_result=self._on_scan_done,
            on_progress=lambda p, m: (self.progress_bar.setValue(p), self._set_progress_text(m)),
            on_error=self._on_scan_err,
            pass_emitter=True,
            on_event=self._on_scan_event,
        )

    def _ov_config_selection(self) -> tuple[str, str]:
        idx = self.ov_config_combo.currentIndex()
        data = self.ov_config_combo.itemData(idx) if idx >= 0 else None
        text = self.ov_config_combo.currentText().strip()
        if data and text == self.ov_config_combo.itemText(idx):
            return str(data), ""
        return "", text

    def _on_scan_event(self, ev: dict) -> None:
        kind = ev.get("kind")
        if kind == "finding":
            f = ev.get("data")
            if f is not None:
                # 实时写入持久情报池（内部已有节流落盘与去重合并），驱动所有风险视图同步
                self.ctx.intel.ingest_findings([f], label="多工具漏洞扫描", save=False)
                self.ctx.schedule_intel_signal()
        elif kind == "engine":
            key = ev.get("key")
            if key in self.engine_cards:
                box, pill, bar, msg = self.engine_cards[key]
                pct = int(ev.get("pct", 0))
                st = ev.get("status", "running")
                m = str(ev.get("msg", ""))
                bar.setValue(pct)
                tone = {"running": "info", "preparing": "info", "done": "ok", "done_warn": "warn", "error": "danger", "skipped": "muted", "cancelled": "warn", "queued": "muted"}.get(st, "info")
                label = {"running": "运行中", "preparing": "准备模板", "done": "完成", "done_warn": "部分完成", "error": "异常", "skipped": "跳过", "cancelled": "已取消", "queued": "排队"}.get(st, st)
                pill.set_tone(tone, label)
                msg.setToolTip(m)
                short_m = m if len(m) <= 26 else m[:25] + "…"
                msg.setText(short_m)
        elif kind == "log":
            line = ev.get("line", "")
            self._log_buffer.append(line)
            if len(self._log_buffer) > 4000:
                self._log_buffer = self._log_buffer[-2000:]

    def _unlock_engine_checkboxes(self) -> None:
        """扫描结束或异常后恢复引擎卡片勾选交互。"""

        for cb in self.eng_cbs.values():
            cb.setEnabled(True)

    def stop_scan(self) -> None:
        if self._worker is not None and safe_running(self._worker):
            self._worker.cancel()
            self._set_progress_text("正在终止本地子进程树并请求停止 OpenVAS 远端任务（已发现结果全部保留）…")

    def _on_scan_done(self, res) -> None:
        self._scan_finished_once = True
        self.elapsed_timer.stop()
        self._flush_logs()
        self.log_flush_timer.stop()
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self._unlock_engine_checkboxes()
        # 最终完整合并与持久化交给后台串行队列异步完成，避免完成回调在主线程阻塞写盘
        self.ctx.submit_findings_and_hosts(res.findings, res.enriched_hosts, label="多工具漏洞扫描完成")
        cross_n = sum(1 for f in res.findings if f.cross_validated)
        errs = [f"{k}: {v['error']}" for k, v in res.engine_stats.items() if v.get("error")]
        self.progress_bar.setValue(100 if not res.cancelled else self.progress_bar.value())
        summary = (
            f"{'已停止（保留已完成部分）' if res.cancelled else '多工具扫描完成'}：耗时 {res.elapsed:.1f}s，"
            f"原始命中 {res.raw_finding_count} 条，跨工具去重后本次涉及 {len(res.findings)} 项独立风险（其中 {cross_n} 项获多工具交叉确认）。"
            "结果已全部保存至情报汇总中心。"
        )
        if errs:
            summary += "\n部分引擎异常提示：" + "；".join(e[:120] for e in errs[:3])
        self._set_progress_text(summary)
        self.fbrowser.reload()
        self.ctx.log_message.emit(f"多工具漏洞扫描结束：本次归并 {len(res.findings)} 项，交叉确认 {cross_n} 项。")

    def _on_scan_err(self, msg: str) -> None:
        self._scan_finished_once = True
        self.elapsed_timer.stop()
        self.log_flush_timer.stop()
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self._unlock_engine_checkboxes()
        self._set_progress_text(f"漏洞扫描流程异常终止（已入库的部分结果仍然保留）：{msg}")
        QMessageBox.warning(self, "扫描异常", msg)


def options_flag(options: VulnScanOptions, key: str) -> bool:
    mapping = {
        "nse": options.use_nse,
        "baseline": options.use_baseline,
        "nuclei": options.use_nuclei,
        "fscan": options.use_fscan,
        "vulners": options.use_vulners,
        "openvas": options.use_openvas,
    }
    if key == "nse":
        return options.use_nse or options.use_vulners
    return bool(mapping.get(key, False))
