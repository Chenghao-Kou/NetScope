from __future__ import annotations

import ipaddress
import time
import webbrowser
import xml.etree.ElementTree as ET
from pathlib import Path

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ...discovery import DiscoveryOptions, discover_network
from ...http_probe import fetch_lan_url_text
from ...intel_reports import export_device_report
from ...models import HostInfo
from ...nmap_parse import parse_nmap_xml
from ...ports import SERVICE_DB
from ...utils import is_locally_administered_mac, ip_sort_key
from ..base_page import BasePage, safe_running
from ..finding_widgets import FindingBrowserWidget
from ..widgets import Card, DataTable, Pill, choose_save_path, make_button, make_check


def _upnp_details_from_url(location: str) -> dict[str, str]:
    if not location:
        return {}
    text, err = fetch_lan_url_text(location, timeout=2.2, max_bytes=262144)
    if err or not text.strip():
        return {}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return {}

    def local(tag: str) -> str:
        return tag.split("}")[-1] if "}" in tag else tag

    details: dict[str, str] = {}
    wanted = {"friendlyName", "manufacturer", "modelDescription", "modelName", "modelNumber", "serialNumber", "deviceType", "UDN"}
    # 只取根主 device 节点字段，避免嵌入子设备覆盖父型号
    dev_el = root if local(root.tag) == "device" else next((el for el in root.iter() if local(el.tag) == "device"), None)
    if dev_el is not None:
        for child in dev_el:
            tag = local(child.tag)
            if tag in wanted and child.text and child.text.strip():
                details[tag] = child.text.strip()[:160]
    # 统计支持的服务类型
    services = []
    for el in root.iter():
        if local(el.tag) == "serviceType" and el.text:
            st = el.text.strip().split(":")[-2] if ":" in el.text else el.text.strip()
            if st and st not in services:
                services.append(st)
    if services:
        details["serviceTypes"] = ", ".join(services[:10])
    return details


class DeviceAnalysisPage(BasePage):
    page_title = "设备分析台"
    page_subtitle = "单设备 360° 综合画像 · 多源指纹证据 · 端口服务演化 · 风险与快照差异追踪"

    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, parent)
        self.current_ip: str = ""
        self._combo_ips: list[str] = []
        self._deep_worker = None

        self.reload_timer = QTimer(self)
        self.reload_timer.setSingleShot(True)
        self.reload_timer.setInterval(380)
        self.reload_timer.timeout.connect(self._refresh_current_if_idle)

        # ---------- 设备头部焦点卡（合并原“操作卡”与“KPI 卡”，首屏只留下一张头部卡 + 详情主体） ----------
        top_card = Card()
        top_card.setProperty("focusCard", "true")
        top_card.body.setContentsMargins(14, 11, 14, 11)
        top_card.body.setSpacing(8)

        # 第一行：选择设备 + 唯一主按钮“一键深度分析” + 常用次操作
        r1 = QHBoxLayout()
        r1.setSpacing(8)
        self.device_combo = QComboBox()
        self.device_combo.setEditable(True)
        self.device_combo.setMinimumWidth(300)
        self.device_combo.setPlaceholderText("选择情报库设备或输入 IP 后回车…")
        self.device_combo.activated.connect(self._on_combo_activated)
        self.device_combo.lineEdit().editingFinished.connect(self._on_combo_edit_done)
        r1.addWidget(self.device_combo, 1)
        r1.addWidget(make_button("上一台", "ghost", on_click=lambda: self._step_device(-1)))
        r1.addWidget(make_button("下一台", "ghost", on_click=lambda: self._step_device(1)))

        self.deep_btn = make_button("一键深度分析", "primary", "monitor", self.start_deep_analysis)
        r1.addWidget(self.deep_btn)
        r1.addWidget(make_button("漏洞扫描此设备", "", "shield", self._jump_vuln_scan))
        r1.addWidget(make_button("导出报告", "ghost", "export", self.export_device))
        top_card.body.addLayout(r1)

        # 第二行：当前设备画像标题 + 风险计数胶囊（只在有对应风险时着色强调）+ 运行提示
        kt = QHBoxLayout()
        kt.setSpacing(6)
        self.dev_title = QLabel("尚未选择设备")
        self.dev_title.setStyleSheet("font-size: 15px; font-weight: 700; color: #f1f5f9;")
        kt.addWidget(self.dev_title)
        self.pill_status = Pill("未选择", "muted")
        kt.addWidget(self.pill_status)
        self.risk_pills = {}
        for key, label, tone in (("critical", "严重", "danger"), ("high", "高危", "warn"), ("medium", "中危", "warn"), ("low", "低危", "muted"), ("total", "活动风险", "info")):
            p = Pill(f"{label} 0", tone)
            self.risk_pills[key] = p
            kt.addWidget(p)
        kt.addSpacing(8)
        self.progress_hint = QLabel("情报库数据已自动汇总，可点击“一键深度分析”补全端口、UPnP 型号与风险基线")
        self.progress_hint.setProperty("kind", "muted")
        self.progress_hint.setStyleSheet("font-size: 11px;")
        kt.addWidget(self.progress_hint, 1)
        top_card.body.addLayout(kt)

        # 第三行：备注标签元数据（保存按钮为普通次级，不用 primary）
        r2 = QHBoxLayout()
        r2.setSpacing(8)
        name_lbl = QLabel("名称")
        name_lbl.setProperty("kind", "muted")
        r2.addWidget(name_lbl)
        self.custom_name_edit = QLineEdit()
        self.custom_name_edit.setPlaceholderText("例如：主路由 / 客厅 NAS")
        self.custom_name_edit.setFixedWidth(180)
        r2.addWidget(self.custom_name_edit)
        note_lbl = QLabel("备注")
        note_lbl.setProperty("kind", "muted")
        r2.addWidget(note_lbl)
        self.note_edit = QLineEdit()
        self.note_edit.setPlaceholderText("位置、用途、负责人或排查备注（持久保存到情报库）")
        r2.addWidget(self.note_edit, 1)
        self.os_opt_cb = make_check("深度含 -O 识别", False, "一键深度分析时附加 Nmap -O 系统识别（需要管理员权限）")
        r2.addWidget(self.os_opt_cb)
        r2.addWidget(make_button("保存备注", "", on_click=self.save_notes))
        top_card.body.addLayout(r2)
        self.root.addWidget(top_card)

        # ---------- 5 个标签页 ----------
        self.tabs = QTabWidget()
        self.root.addWidget(self.tabs, 1)

        # Tab 1 综合画像
        t1 = QWidget()
        t1_lay = QVBoxLayout(t1)
        t1_lay.setContentsMargins(8, 8, 8, 8)
        sp1 = QSplitter(Qt.Orientation.Horizontal)
        left_card = Card("身份、网络与指纹识别")
        form_wrap = QWidget()
        form = QFormLayout(form_wrap)
        form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        form.setVerticalSpacing(6)
        self.info_labels = {}
        for key, title in (
            ("ip", "IP 地址"), ("mac", "MAC 与地址属性"), ("vendor", "OUI 厂商"), ("names", "全部主机名线索"),
            ("os", "操作系统判定"), ("devtype", "设备类型"), ("nb", "NetBIOS / 工作组"), ("upnp", "UPnP 设备描述"),
            ("net_rel", "与本机网络关系"), ("open", "当前记录开放端口"),
        ):
            lbl = QLabel("—")
            lbl.setWordWrap(True)
            lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            kl = QLabel(title)
            kl.setProperty("kind", "muted")
            form.addRow(kl, lbl)
            self.info_labels[key] = lbl
        lscroll = QScrollArea()
        lscroll.setWidgetResizable(True)
        lscroll.setWidget(form_wrap)
        left_card.body.addWidget(lscroll)
        sp1.addWidget(left_card)

        right_w = QWidget()
        rw_l = QVBoxLayout(right_w)
        rw_l.setContentsMargins(0, 0, 0, 0)
        ev_card = Card("OS 判定证据链（按信号来源展示）")
        self.evidence_view = QPlainTextEdit()
        self.evidence_view.setReadOnly(True)
        self.evidence_view.setWordWrapMode(__import__("PySide6.QtGui", fromlist=["QTextOption"]).QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        ev_card.body.addWidget(self.evidence_view)
        rw_l.addWidget(ev_card, 3)

        snap_card = Card("历史快照记录", "每次扫描结束后自动形成快照用于前后差异对比")
        self.snap_table = DataTable(["时间", "来源", "开放端口", "严重+高危"], multi=False, stretch_last=True)
        self.snap_table.set_default_widths([125, 210, 80, 90])
        snap_card.body.addWidget(self.snap_table)
        rw_l.addWidget(snap_card, 2)
        sp1.addWidget(right_w)
        sp1.setSizes([520, 820])
        t1_lay.addWidget(sp1)
        self.tabs.addTab(t1, "综合画像")

        # Tab 2 端口与服务
        t2 = QWidget()
        t2_lay = QVBoxLayout(t2)
        t2_lay.setContentsMargins(8, 8, 8, 8)
        pb = QHBoxLayout()
        self.port_only_open_cb = make_check("仅看当前记录开放端口", True)
        self.port_only_open_cb.toggled.connect(self._load_ports_tab)
        pb.addWidget(self.port_only_open_cb)
        self.port_search = QLineEdit()
        self.port_search.setPlaceholderText("搜索端口、服务、版本或 Banner…")
        self.port_search.textChanged.connect(self._load_ports_tab)
        pb.addWidget(self.port_search, 1)
        self.port_count_lbl = QLabel("")
        self.port_count_lbl.setProperty("kind", "muted")
        pb.addWidget(self.port_count_lbl)
        pb.addWidget(make_button("基线安全审计", icon_name="shield", on_click=self.run_baseline_on_device))
        pb.addWidget(make_button("Nmap -sV 补全服务版本", on_click=lambda: self.current_ip and self.ctx.nmap_requested.emit(self.current_ip, "service", "", True)))
        t2_lay.addLayout(pb)
        self.port_table = DataTable(["端口", "协议", "状态", "服务", "产品", "版本", "Banner / 详情", "信息来源"], multi=False, stretch_last=True)
        self.port_table.set_default_widths([58, 52, 68, 92, 120, 110, 290, 80])
        self.port_table.doubleClicked.connect(self._on_port_double)
        self.port_table.add_extra_action("用 Nmap -sV 识别此端口服务", self._nmap_single_port)
        self.port_table.add_extra_action("复制端口号", self._copy_port_num)
        t2_lay.addWidget(self.port_table, 1)
        self.tabs.addTab(t2, "端口与服务指纹")

        # Tab 3 风险漏洞（共用风险浏览器）
        t3 = QWidget()
        t3_lay = QVBoxLayout(t3)
        t3_lay.setContentsMargins(8, 8, 8, 8)
        self.fbrowser = FindingBrowserWidget(self.ctx, fixed_host="")
        t3_lay.addWidget(self.fbrowser)
        self.tabs.addTab(t3, "漏洞与风险台账")

        # Tab 4 差异与时间线
        t4 = QWidget()
        t4_lay = QVBoxLayout(t4)
        t4_lay.setContentsMargins(8, 8, 8, 8)
        db = QHBoxLayout()
        db.addWidget(make_button("记录当前基准快照", "", "clock", self.record_snapshot))
        db.addWidget(make_button("重新计算快照差异", on_click=self._load_diff_tab))
        db.addStretch(1)
        t4_lay.addLayout(db)
        self.diff_view = QPlainTextEdit()
        self.diff_view.setReadOnly(True)
        self.diff_view.setMaximumHeight(125)
        self.diff_view.setProperty("mono", True)
        t4_lay.addWidget(self.diff_view)

        dsp = QSplitter(Qt.Orientation.Horizontal)
        mac_card = Card("MAC 地址历史", "检测同一 IP 在不同时间对应的 MAC 变化")
        self.mac_table = DataTable(["MAC 地址", "首次记录", "最近记录"], multi=False, stretch_last=True)
        self.mac_table.set_default_widths([140, 135, 135])
        mac_card.body.addWidget(self.mac_table)
        dsp.addWidget(mac_card)

        tl_card = Card("设备活动时间线", "首次发现、端口增减、系统更新、风险命中、人工状态变更全部留痕")
        self.timeline_table = DataTable(["时间", "类型", "事件详情"], multi=False, stretch_last=True)
        self.timeline_table.set_default_widths([135, 62, 420])
        tl_card.body.addWidget(self.timeline_table)
        dsp.addWidget(tl_card)
        dsp.setSizes([380, 960])
        t4_lay.addWidget(dsp, 1)
        self.tabs.addTab(t4, "快照差异与时间线")

        # Tab 5 脚本与来源
        t5 = QWidget()
        t5_lay = QVBoxLayout(t5)
        t5_lay.setContentsMargins(8, 8, 8, 8)
        self.raw_view = QPlainTextEdit()
        self.raw_view.setReadOnly(True)
        self.raw_view.setProperty("mono", True)
        t5_lay.addWidget(self.raw_view)
        self.tabs.addTab(t5, "NSE 脚本与来源追溯")

        self.ctx.intel_changed.connect(self.reload_timer.start)
        self.refresh_device_list()
        # 默认选中情报库第一台在线设备
        devs = self.ctx.intel.list_devices()
        first_ip = next((d["ip"] for d in devs if d["status"] == "up"), devs[0]["ip"] if devs else "")
        if first_ip:
            self.focus_device(first_ip)

    # ---------------- 下拉列表与定位 ----------------

    def refresh_device_list(self) -> None:
        devs = self.ctx.intel.list_devices()
        ips = [d["ip"] for d in devs]
        if ips != self._combo_ips:
            self._combo_ips = ips
            self.device_combo.blockSignals(True)
            cur = self.current_ip
            self.device_combo.clear()
            for d in devs:
                name = d["custom_name"] or d["hostname"] or d["vendor"] or "未命名"
                st_tag = "" if d["status"] == "up" else " [被动线索]"
                label = f"{d['ip']}  ·  {name[:28]}{st_tag}  (端口 {d['open_count']} | 风险 {d['risk_open']})"
                self.device_combo.addItem(label, d["ip"])
            self.device_combo.blockSignals(False)
            if cur and cur in ips:
                self._select_combo_ip(cur)
            elif ips and not self.current_ip:
                self.focus_device(ips[0])

    def _select_combo_ip(self, ip: str) -> None:
        idx = self.device_combo.findData(ip)
        self.device_combo.blockSignals(True)
        if idx >= 0:
            self.device_combo.setCurrentIndex(idx)
        else:
            self.device_combo.setEditText(ip)
        self.device_combo.blockSignals(False)

    def focus_device(self, ip: str) -> None:
        ip = (ip or "").strip()
        if not ip:
            return
        self.current_ip = ip
        self.refresh_device_list()
        self._select_combo_ip(ip)
        self.load_device(ip)

    def _on_combo_activated(self, index: int) -> None:
        ip = self.device_combo.itemData(index)
        if ip:
            self.focus_device(str(ip))

    def _on_combo_edit_done(self) -> None:
        txt = self.device_combo.currentText().strip()
        if not txt:
            return
        ip = txt.split()[0].strip("，,")
        if ip != self.current_ip:
            self.focus_device(ip)

    def _step_device(self, delta: int) -> None:
        devs = self.ctx.intel.list_devices()
        ips = [d["ip"] for d in devs]
        if not ips:
            return
        try:
            idx = ips.index(self.current_ip)
        except ValueError:
            idx = 0
        self.focus_device(ips[(idx + delta) % len(ips)])

    def _refresh_current_if_idle(self) -> None:
        self.refresh_device_list()
        if self.current_ip:
            self.load_device(self.current_ip)

    # ---------------- 视图加载 ----------------

    def load_device(self, ip: str) -> None:
        self.current_ip = ip
        full = self.ctx.intel.get_host_full(ip)
        self.custom_name_edit.blockSignals(True)
        self.note_edit.blockSignals(True)
        if not self.custom_name_edit.hasFocus():
            self.custom_name_edit.setText(full.get("custom_name", ""))

        # 若用户正在“备注”框输入，后台 intel_changed 刷新不得覆盖其未保存文本
        if not self.note_edit.hasFocus() and full.get("note", "") != self.note_edit.text():
            self.note_edit.setText(full.get("note", ""))
        self.custom_name_edit.blockSignals(False)
        self.note_edit.blockSignals(False)

        h: HostInfo | None = full.get("host_obj")
        title_name = full.get("custom_name") or (h.hostname if h and h.hostname else "") or (h.vendor if h and h.vendor else "") or "未命名设备"
        self.dev_title.setText(f"{ip}  ·  {title_name}")

        if not h:
            self.pill_status.set_tone("warn", "尚未入库")
            self.progress_hint.setText("该 IP 尚未进入情报库。点击上方“一键深度分析此设备”立即采集它的指纹、端口与风险基线。")
            for k in self.info_labels:
                self.info_labels[k].setText("—")
            self.evidence_view.setPlainText("暂无指纹记录。可点击“一键深度分析此设备”开始采集。")
            self.snap_table.set_rows([])
            self.fbrowser.set_fixed_host(ip)
            self.diff_view.setPlainText("暂无快照。")
            self.mac_table.set_rows([])
            self.timeline_table.set_rows([])
            self.raw_view.setPlainText("")
            self._update_risk_pills(None)
            return

        st = h.status
        self.pill_status.set_tone("ok" if st == "up" else "warn", "主动确认在线" if st == "up" else "ARP 被动邻居线索")
        self.progress_hint.setText(f"最后情报更新时间：{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(full.get('last_ingest_ts', time.time())))}  |  快照 {len(full.get('snapshots', []))} 份  |  风险记录 {len(full.get('findings_list', []))} 条")

        rc = full.get("risk_counts", {})
        self.risk_pills["critical"].set_tone("danger", f"严重 {rc.get('critical', 0)}")
        self.risk_pills["high"].set_tone("warn", f"高危 {rc.get('high', 0)}")
        self.risk_pills["medium"].set_tone("warn", f"中危 {rc.get('medium', 0)}")
        self.risk_pills["low"].set_tone("info", f"低危 {rc.get('low', 0)}")
        self.risk_pills["total"].set_tone("info", f"活动风险 {sum(rc.values())}")

        mac_txt = h.mac or "未获取"
        if h.mac:
            mac_txt += "（本地随机 MAC）" if is_locally_administered_mac(h.mac) else "（全球单播 OUI 地址）"
        all_names = list(dict.fromkeys([x for x in ([h.hostname] + list(h.aliases)) if x]))
        conf = f"Nmap 指纹匹配度 {h.os_accuracy}%" if h.os_accuracy is not None else (f"启发式置信约 {h.os_confidence}%" if h.os_confidence else "未量化")

        upnp_lines = []
        if h.upnp_details:
            label_map = {"friendlyName": "名称", "manufacturer": "厂商", "modelName": "型号", "modelNumber": "型号编号", "serialNumber": "序列号", "serviceTypes": "服务类型"}
            for k in ("friendlyName", "manufacturer", "modelName", "modelNumber", "serialNumber", "serviceTypes"):
                if h.upnp_details.get(k):
                    upnp_lines.append(f"{label_map.get(k, k)}: {h.upnp_details[k]}")
        elif h.upnp_server:
            upnp_lines.append(h.upnp_server)

        # 网络关系分析（只取轻量网络上下文，不再调用全库深拷贝的 analysis_summary()）
        net_ctx = self.ctx.intel.get_network_context()
        gw = net_ctx.get("gateway", "")
        pip = net_ctx.get("primary_ip", "")
        rel = []
        if ip == pip:
            rel.append("本机自身接口地址")
        if gw and ip == gw:
            rel.append("本机默认网关（核心网络出口设备）")
        try:
            ip_net = ipaddress.ip_address(ip)
            gw_ip = ipaddress.ip_address(gw) if gw else None
            if gw_ip and gw and str(ip_net).startswith("192.168."):
                # 粗粒度 /24 同网段提示
                rel.append("与默认网关在同一 /24 私网段")
        except ValueError:
            pass
        if not rel:
            rel.append("非默认网关设备" if gw else "未采集本机网关上下文")

        self.info_labels["ip"].setText(h.ip)
        self.info_labels["mac"].setText(mac_txt)
        self.info_labels["vendor"].setText(h.vendor or "—")
        self.info_labels["names"].setText(", ".join(all_names) if all_names else "（未解析到主机名，可尝试 NetBIOS/mDNS）")
        self.info_labels["os"].setText(f"{h.os_name or '未知'}  [{conf}]")
        self.info_labels["devtype"].setText(h.device_type or "—")
        self.info_labels["nb"].setText((", ".join(h.netbios_names) or "—") + (f"  (工作组 {h.workgroup})" if h.workgroup else ""))
        self.info_labels["upnp"].setText("\n".join(upnp_lines) if upnp_lines else "—")
        self.info_labels["net_rel"].setText("；".join(dict.fromkeys(rel)))
        self.info_labels["open"].setText(", ".join(map(str, full.get("current_open_ports", []))) or "（未记录开放端口）")

        ev_lines = [f"当前系统名称：{h.os_name or '未知'}", f"置信/匹配：{conf}", f"设备类型：{h.device_type or '未知'}", "", "【判定证据明细】"]
        for idx, ev in enumerate(h.os_evidence, 1):
            ev_lines.append(f"{idx:2d}. {ev}")
        if h.mdns_info:
            ev_lines.append(f"\nmDNS 指纹补充：{h.mdns_info}")
        self.evidence_view.setPlainText("\n".join(ev_lines))

        snap_rows = [
            [time.strftime("%m-%d %H:%M:%S", time.localtime(s.get("ts", 0))), s.get("source", ""), len(s.get("open_ports", [])), f"{s.get('risk', {}).get('critical', 0) + s.get('risk', {}).get('high', 0)}"]
            for s in reversed(full.get("snapshots", []))
        ]
        self.snap_table.set_rows(snap_rows, preserve_selection_col=None)

        self._current_full = full
        self._load_ports_tab(full)
        self.fbrowser.set_fixed_host(ip)
        self._load_diff_tab(full)
        self._load_raw_tab(full)

    def _update_risk_pills(self, _arg) -> None:
        for p in self.risk_pills.values():
            p.set_tone("muted", p.text().split()[0] + " 0")

    def _load_ports_tab(self, full=None) -> None:
        # 注意：toggled(bool) 信号可能把 bool 传进来，因此只接受 dict 类型的 full，避免误用
        if not isinstance(full, dict):
            full = getattr(self, "_current_full", None)
        if not full:
            self.port_table.set_rows([])
            return
        h: HostInfo = full["host_obj"]
        open_set = set(full.get("current_open_ports", []))
        # 使用 get_host_full 返回的线程安全深拷贝 port_states，不再直接无锁读取 self.ctx.intel.records
        pst = full.get("port_states", {}) if isinstance(full.get("port_states"), dict) else {}
        q = self.port_search.text().strip().lower()
        only_open = self.port_only_open_cb.isChecked()

        # 性能红线：先按 only_open 与搜索词过滤，再拼行，绝不为被过滤掉的端口预先构造 PortInfo 对象
        rows = []
        count = 0
        plist = sorted(h.ports, key=lambda p: (p.port, p.protocol))
        known_nums = {p.port for p in plist}
        for p in plist:
            cur_st = pst.get(str(p.port), {}).get("state", p.state)
            is_open = (p.port in open_set) or cur_st.startswith("open")
            if only_open and not is_open:
                continue
            svc = p.service or SERVICE_DB.service_name(p.port, p.protocol)
            hay = f"{p.port} {svc} {p.product} {p.version} {p.version_text} {p.banner}".lower()
            if q and q not in hay:
                continue
            count += 1
            rows.append([
                p.port, p.protocol.upper(), "open" if is_open else cur_st, svc or "—",
                p.product or "—", p.version or "—", (p.version_text if p.version else (p.banner or "—"))[:120], p.source or "综合",
            ])
        # 仅在用户主动关闭“仅看开放端口”时，才补充 port_states 中 h.ports 缺失的“历史状态追踪”行。
        # 正常数据已瘦身到 ≤256 条；但若旧缓存或异常数据里仍有几万条，逐行创建 Qt 单元格(set_rows 6.5 万行≈9.6s)
        # 会再次拖死主线程。因此这里按时间倒序最多展示最近 MAX_TRACE_ROWS 条并明确告知总数。
        trace_total = 0
        trace_shown = 0
        MAX_TRACE_ROWS = 500
        if not only_open:
            trace_candidates = []
            for ps_k, st_info in pst.items():
                if not ps_k.isdigit() or int(ps_k) in known_nums or not isinstance(st_info, dict):
                    continue
                pnum = int(ps_k)
                st_name = str(st_info.get("state", ""))
                if pnum in open_set or st_name.startswith("open"):
                    continue
                svc = SERVICE_DB.service_name(pnum, str(st_info.get("proto", "tcp")))
                if q and q not in f"{pnum} {svc} {st_name}".lower():
                    continue
                trace_total += 1
                try:
                    ts = float(st_info.get("ts", 0) or 0)
                except (TypeError, ValueError):
                    ts = 0.0
                trace_candidates.append((ts, pnum, st_info, st_name, svc))
            trace_candidates.sort(key=lambda x: x[0], reverse=True)
            for _ts, pnum, st_info, st_name, svc in trace_candidates[:MAX_TRACE_ROWS]:
                trace_shown += 1
                count += 1
                rows.append([pnum, str(st_info.get("proto", "tcp")).upper(), st_name, svc or "—", "—", "—", "（端口状态追踪记录）", "状态追踪"])

        self.port_table.set_rows(rows, preserve_selection_col=0)
        if trace_total > trace_shown:
            self.port_count_lbl.setText(f"显示 {count} 个端口记录（历史状态追踪共 {trace_total} 条，仅展示最近 {trace_shown} 条）")
        else:
            self.port_count_lbl.setText(f"显示 {count} 个端口记录")

    def _on_port_double(self, index) -> None:
        it = self.port_table.item(index.row(), 0)
        if it and self.current_ip:
            self.ctx.nmap_requested.emit(self.current_ip, "service", it.text(), True)

    def _nmap_single_port(self, rows: list[int]) -> None:
        if rows and self.current_ip:
            it = self.port_table.item(rows[0], 0)
            if it:
                self.ctx.nmap_requested.emit(self.current_ip, "service", it.text(), True)

    def _copy_port_num(self, rows: list[int]) -> None:
        if rows:
            from PySide6.QtWidgets import QApplication

            it = self.port_table.item(rows[0], 0)
            if it:
                QApplication.clipboard().setText(it.text())

    def _load_diff_tab(self, full=None) -> None:
        if not self.current_ip:
            return
        self.diff_view.setPlainText("\n".join(self.ctx.intel.compare_ip_snapshots(self.current_ip)))
        # 复用外层已获取的 full，避免一次页面刷新重复深拷贝多次情报记录
        if not isinstance(full, dict):
            full = self.ctx.intel.get_host_full(self.current_ip)
        mac_rows = [
            [m.get("mac", ""), time.strftime("%Y-%m-%d %H:%M", time.localtime(m.get("first_seen", 0))), time.strftime("%Y-%m-%d %H:%M", time.localtime(m.get("last_seen", 0)))]
            for m in full.get("mac_history", [])
        ]
        self.mac_table.set_rows(mac_rows, preserve_selection_col=0)
        kind_cn = {"info": "信息", "alert": "告警", "change": "变化", "risk": "风险"}
        tl_rows = [
            [time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.get("ts", 0))), kind_cn.get(e.get("kind"), e.get("kind", "")), e.get("text", "")]
            for e in full.get("timeline", [])
        ]
        self.timeline_table.set_rows(tl_rows, preserve_selection_col=None)

    def _load_raw_tab(self, full=None) -> None:
        # 复用外层传入的 full；独立调用时才重新拉取
        if not isinstance(full, dict):
            full = self.ctx.intel.get_host_full(self.current_ip) if self.current_ip else {}
        if not full:
            self.raw_view.setPlainText("")
            return
        h: HostInfo = full["host_obj"]
        lines = ["【信息来源批次（证据可追溯）】"]
        for s in full.get("sources", []):
            ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.get("ts", 0)))
            lines.append(f"[{ts}] {s.get('label', '')}" + (f"  ->  {s.get('ref')}" if s.get("ref") else ""))
        lines.append("\n【端口级 NSE 脚本输出】")
        any_script = False
        for p in sorted(h.ports, key=lambda x: x.port):
            for sid, out in p.scripts.items():
                if out.strip():
                    any_script = True
                    lines.append(f"\n--- {h.ip}:{p.port}/{p.protocol} [{sid}] ---\n{out}")
        if not any_script:
            lines.append("（暂无端口级 NSE 脚本输出；可点击“Nmap -sV 服务识别”或在 Nmap 工作台运行带 NSE 的预设）")
        if h.scripts:
            lines.append("\n【主机级 NSE 脚本输出】")
            for sid, out in h.scripts.items():
                lines.append(f"\n[{sid}]\n{out}")
        if h.upnp_location:
            lines.append(f"\n【UPnP 描述文档地址】\n{h.upnp_location}")
        self.raw_view.setPlainText("\n".join(lines))

    # ---------------- 标签与动作 ----------------

    def save_notes(self) -> None:
        if not self.current_ip:
            QMessageBox.information(self, "请先选择设备", "请先选择一台设备或输入 IP 定位后再保存备注。")
            return
        ip = self.current_ip
        name_txt = self.custom_name_edit.text()
        note_txt = self.note_edit.text()

        def _after(_res=None) -> None:
            # 后台队列更新并落盘完成后回主线程刷新界面
            self.refresh_device_list()
            self._select_combo_ip(ip)
            self.ctx.log_message.emit(f"已保存 {ip} 的名称与备注（已持久化到情报库）。")
            self.load_device(ip)

        # update_host_note 内部会写 JSON 落盘：放到后台串行队列，主线程不卡顿
        self.ctx.submit_intel_task(lambda: self.ctx.intel.update_host_note(ip, name_txt, note_txt), on_done=_after)

    def record_snapshot(self) -> None:
        if not self.current_ip:
            return
        ip = self.current_ip

        def _after(ok) -> None:
            if ok:
                # load_device 内部已统一刷新快照对比标签页，无需重复调用 _load_diff_tab()
                self.load_device(ip)
                self.ctx.log_message.emit(f"已为 {ip} 记录基准快照。")

        # 记录快照并立即落盘：放到后台串行队列执行，完成后回主线程刷新
        self.ctx.submit_intel_task(lambda: self.ctx.intel.record_manual_snapshot(ip, "手动基准快照"), on_done=_after)

    def _jump_vuln_scan(self) -> None:
        if self.current_ip:
            self.ctx.vuln_requested.emit(self.current_ip, True)

    def export_device(self) -> None:
        if not self.current_ip:
            return
        ip = self.current_ip
        full = self.ctx.intel.get_host_full(ip)
        if not full:
            QMessageBox.information(self, "暂无报告数据", "该设备尚未进入情报库，请先运行“一键深度分析此设备”。")
            return
        path = choose_save_path(
            self,
            f"device_{ip}_{time.strftime('%Y%m%d_%H%M%S')}.html",
            "HTML 设备分析报告 (*.html);;JSON 完整记录 (*.json)",
        )
        if not path:
            return
        fmt = "json" if path.lower().endswith(".json") else "html"
        diff = self.ctx.intel.compare_ip_snapshots(ip)
        self.progress_hint.setText("正在后台生成设备分析报告…")

        def job():
            return export_device_report(full, diff, path, fmt)

        def done(out) -> None:
            self.progress_hint.setToolTip(f"已导出设备报告：{out}")
            self.ctx.log_message.emit(f"已导出设备报告：{out}")
            if fmt == "html":
                webbrowser.open(Path(out).as_uri())

        self.run_export_async(job, label="导出设备报告", on_success=done, on_error=lambda m: (self.progress_hint.setText("报告导出失败"), QMessageBox.warning(self, "导出失败", m)))

    # ---------------- 快速基线与深度分析 ----------------

    def run_baseline_on_device(self) -> None:
        if not self.current_ip:
            return
        ip = self.current_ip
        hi = self.ctx.intel.get_host_info(ip)
        open_ports = [p for p in (hi.ports if hi else []) if p.state.startswith("open")]
        if not open_ports:
            QMessageBox.information(self, "暂无开放端口", "当前没有记录到该主机的开放端口，可先运行“一键深度分析此设备”。")
            return

        from ...vuln_native import audit_host_ports

        def work(_p, _c):
            return audit_host_ports(ip, open_ports, timeout=2.0)

        def done(res) -> None:
            # 后台异步入库与写盘，避免主线程在信号槽中直接执行 intel.flush()
            self.ctx.submit_findings_and_hosts(res.findings, [], label="设备端口基线审计")
            QMessageBox.information(self, "基线审计完成", f"检查 {res.checked_ports} 个开放端口，发现/更新 {len(res.findings)} 项风险线索（已自动写入情报库）。")

        self.run_task(work, on_result=done, on_error=lambda m: QMessageBox.warning(self, "审计异常", m))

    def start_deep_analysis(self) -> None:
        if not self.current_ip:
            QMessageBox.information(self, "请先选择目标", "请输入一个 IP 或选择设备后再开始深度分析。")
            return
        if safe_running(self._deep_worker):
            QMessageBox.information(self, "分析进行中", "当前设备深度分析仍在运行中。")
            return
        if not self.ctx.require_authorization(self):
            return

        ip = self.current_ip
        nmap_path = self.ctx.nmap_path
        with_os = self.os_opt_cb.isChecked()

        def job(prog, cancel, emit):
            collected_hosts: list[HostInfo] = []
            notes: list[str] = []

            # 阶段 1：单主机多源发现（含 Top100 端口）
            prog(5, f"[1/3] 正在对 {ip} 进行多源发现与 Top100 端口探测…")
            dres = discover_network(
                [ip],
                DiscoveryOptions(mode="fast", port_mode="top100", netbios=True, dns=True, ssdp=True, mdns=True, use_nmap_discover=True, nmap_path=nmap_path),
                oui=self.ctx.oui, cancel_event=cancel,
                on_host=lambda h: emit({"kind": "host", "data": h}),
            )
            notes.extend(dres.notes)
            collected_hosts.extend(dres.hosts)
            base_h = next((h for h in dres.hosts if h.ip == ip), HostInfo(ip=ip))

            # 阶段 2：UPnP 设备描述 XML 补充型号/厂商/序列号
            prog(55, "[2/3] 正在读取 UPnP 设备描述文档并执行 Nmap 服务识别…")
            if base_h.upnp_location:
                details = _upnp_details_from_url(base_h.upnp_location)
                if details:
                    base_h.upnp_details.update(details)
                    model_str = " ".join(x for x in (details.get("manufacturer"), details.get("modelName")) if x)
                    if model_str:
                        base_h.os_evidence.insert(0, f"UPnP 设备描述型号：{model_str}" + (f"（{details.get('friendlyName')}）" if details.get('friendlyName') else ""))
            emit({"kind": "host", "data": base_h})

            # 阶段 2b：Nmap -sV（可选 -O）
            if nmap_path and not cancel.is_set():
                import tempfile

                from ...vuln_scan import _exec_streaming

                open_nums = sorted({p.port for p in base_h.open_ports() if p.protocol == "tcp"})
                if not open_nums:
                    open_nums = [22, 23, 80, 135, 139, 443, 445, 3389, 8080]
                wdir = Path(tempfile.mkdtemp(prefix="ns_dev_deep_"))
                xp = (wdir / "dev.xml").resolve()
                n_args = [
                    nmap_path, "-sV", "--version-light", "-n", "-Pn", "-T4",
                    "-p", ",".join(map(str, open_nums[:160])), "-oX", str(xp),
                    "--script", "smb-os-discovery,nbstat,http-title,http-server-header,ssh-hostkey",
                ]
                if with_os:
                    n_args.extend(["-O", "--osscan-limit", "--osscan-guess"])
                n_args.append(ip)
                _exec_streaming(
                    n_args, cwd=str(Path(nmap_path).parent), cancel_event=cancel, timeout_sec=75,
                    extra_env={"NMAPDIR": str(Path(nmap_path).parent)},
                )
                if xp.is_file() and xp.stat().st_size > 0:
                    try:
                        rep = parse_nmap_xml(xp, include_down=False)
                        for nh in rep.hosts:
                            base_h.merge(nh)
                            # Nmap -sV 更精细的端口状态同步
                            for np in nh.ports:
                                base_h.upsert_port(np)
                            emit({"kind": "host", "data": base_h})
                        collected_hosts.append(base_h)
                    except Exception as exc:
                        notes.append(f"Nmap XML 解析提示：{exc}")
                import shutil

                shutil.rmtree(wdir, ignore_errors=True)

            # 阶段 3：原生暴露面/TLS/HTTP 风险基线审计
            open_objs = [p for p in base_h.open_ports()]
            prog(85, f"[3/3] 正在对 {len(open_objs)} 个开放端口执行原生安全基线审计…")
            from ...vuln_native import audit_host_ports

            native = audit_host_ports(ip, open_objs, timeout=2.0, cancel_event=cancel) if open_objs else None
            findings = native.findings if native else []
            for ep in (native.enriched_ports if native else []):
                base_h.upsert_port(ep)
            collected_hosts.append(base_h)
            return {"hosts": collected_hosts, "findings": findings, "notes": notes, "cancelled": cancel.is_set(), "open_count": len(base_h.open_ports())}

        def on_ev(ev: dict) -> None:
            if ev.get("kind") == "host":
                h = ev.get("data")
                if isinstance(h, HostInfo):
                    self.ctx.merge_host(h, source_label="设备深度分析")

        def on_prog(p: int, m: str) -> None:
            self.progress_hint.setText(m)
            self.progress_hint.setToolTip(m)

        def _stored(st: dict, cancelled: bool, notes: list[str], open_n: int) -> None:
            # 后台入库与 flush 完成后回到主线程执行：只更新文字提示与本地视图
            self.load_device(ip)
            self.progress_hint.setText(
                f"深度分析{'已停止' if cancelled else '完成'}：开放端口 {open_n} 个，本次新增风险 {st['new']} 项、更新 {st['updated']} 项。"
                + (f"（{'；'.join(notes[:2])[:120]}）" if notes else "")
            )

        def done(res: dict) -> None:
            self.deep_btn.setEnabled(True)
            notes = list(res.get("notes", []))
            cancelled = bool(res.get("cancelled", False))
            open_n = int(res.get("open_count", 0))
            # 先把按钮恢复与进度提示交给主线程，入库、JSON 序列化与落盘全部放到后台队列，完成后回调更新计数
            self.progress_hint.setText("采集完成，正在后台写入情报库并保存快照…")
            self.ctx.submit_findings_and_hosts(
                res["findings"],
                res["hosts"],
                label="设备一键深度分析",
                on_done=lambda st: _stored(st, cancelled, notes, open_n),
            )

        def on_err(msg: str) -> None:
            # 异常时务必恢复主按钮可用状态，避免失败后按钮永久灰掉
            self.deep_btn.setEnabled(True)
            QMessageBox.warning(self, "深度分析未完成", msg)

        self.deep_btn.setEnabled(False)
        self._deep_worker = self.run_task(job, on_result=done, on_progress=on_prog, on_error=on_err, pass_emitter=True, on_event=on_ev)
