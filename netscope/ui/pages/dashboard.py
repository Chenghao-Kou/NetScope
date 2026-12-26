"""总览仪表盘页面。

视觉层级（一主两辅）：
1. 顶部焦点卡：3 个核心态势数字（情报库设备、待处理风险[仅 >0 时告警色]、当前连接数）+ 唯一主行动引导区；
2. 左侧主体：放大的实时吞吐曲线 + 一行内联次要连接统计（不再为每个指标画一张卡片）；
3. 右侧标签面板：关注风险（默认）/ 进程排行 / 连接状态分布，避免四块内容同屏争抢注意力。

注意：环境状态（Nmap / Npcap / 权限）统一由主窗口顶栏展示，本页不再重复绘制环境状态胶囊。
"""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QHBoxLayout, QLabel, QTabWidget, QVBoxLayout, QWidget

from ...utils import format_rate, is_local_or_private_ip
from ..base_page import BasePage
from ..widgets import Card, DataTable, StateBreakdown, TrafficChart, make_button


class DashboardPage(BasePage):
    page_title = "总览仪表盘"
    page_subtitle = "网络与资产实时态势 · 从发现主机到漏洞扫描的三步工作流"

    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, parent)
        self._busy = False
        self._top_proc_names: list[str] = []
        self.timer = QTimer(self)
        self.timer.setInterval(max(1000, int(ctx.settings.get("refresh_interval_ms", 3000))))
        self.timer.timeout.connect(self.refresh)

        # ==================== 1. 顶部态势焦点与行动引导 ====================
        hero = Card()
        hero.setProperty("focusCard", "true")
        hero.body.setContentsMargins(18, 14, 18, 14)
        hero.body.setSpacing(10)

        hero_row = QHBoxLayout()
        hero_row.setSpacing(24)

        # 左侧：3 个大数字指标（内联排布，避免 3 张独立卡片的边框切碎）
        metrics_col = QVBoxLayout()
        metrics_col.setSpacing(8)
        m_label = QLabel("当前局域网与资产态势")
        m_label.setProperty("kind", "sectionLabel")
        metrics_col.addWidget(m_label)

        nums_row = QHBoxLayout()
        nums_row.setSpacing(30)

        def big_metric(caption: str) -> tuple[QVBoxLayout, QLabel]:
            box = QVBoxLayout()
            box.setSpacing(2)
            val = QLabel("—")
            val.setStyleSheet("font-size: 30px; font-weight: 700; color: #f8fafc;")
            sub = QLabel(caption)
            sub.setProperty("kind", "muted")
            sub.setStyleSheet("font-size: 11px;")
            box.addWidget(val)
            box.addWidget(sub)
            return box, val

        b1, self.hero_devices = big_metric("情报库已知设备")
        b2, self.hero_risk = big_metric("待处理安全风险")
        b3, self.hero_conns = big_metric("本机当前网络连接")
        for b in (b1, b2, b3):
            nums_row.addLayout(b)
        nums_row.addStretch(1)
        metrics_col.addLayout(nums_row)

        self.lbl_iface_info = QLabel("正在读取本机默认网络接口…")
        self.lbl_iface_info.setProperty("kind", "muted")
        self.lbl_iface_info.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        metrics_col.addWidget(self.lbl_iface_info)
        hero_row.addLayout(metrics_col, 3)

        # 右侧：清晰的三步行动入口（只有第 1 步用 primary 高亮）
        action_col = QVBoxLayout()
        action_col.setSpacing(7)
        act_title = QLabel("快速开始")
        act_title.setProperty("kind", "sectionLabel")
        action_col.addWidget(act_title)

        self.btn_quick_hosts = make_button("① 扫描内网主机", "primary", "radar", lambda: self.ctx.navigate_requested.emit("hosts"))
        self.btn_quick_vuln = make_button("② 多工具漏洞扫描", "", "shield", lambda: self.ctx.navigate_requested.emit("vuln"))
        self.btn_quick_intel = make_button("③ 查看情报汇总分析", "", "layers", lambda: self.ctx.navigate_requested.emit("intel"))
        for b in (self.btn_quick_hosts, self.btn_quick_vuln, self.btn_quick_intel):
            b.setFixedHeight(34)
            action_col.addWidget(b)

        pub_row = QHBoxLayout()
        self.lbl_public_ip = QLabel("公网出口：按需查询")
        self.lbl_public_ip.setProperty("kind", "muted")
        self.lbl_public_ip.setStyleSheet("font-size: 11px;")
        btn_pub = make_button("查询公网 IP", "ghost", "globe", self.query_public_ip)
        btn_pub.setFixedHeight(26)
        btn_pub.setStyleSheet("font-size: 11px; padding: 1px 6px;")
        pub_row.addWidget(self.lbl_public_ip)
        pub_row.addStretch(1)
        pub_row.addWidget(btn_pub)
        action_col.addLayout(pub_row)

        hero_row.addLayout(action_col, 2)
        hero.body.addLayout(hero_row)
        self.root.addWidget(hero, 0)

        # ==================== 2. 主体区：左侧大流量图 + 右侧关注面板 ====================
        mid = QHBoxLayout()
        mid.setSpacing(12)

        chart_card = Card("实时网络吞吐", "所有物理/活动网卡合计速率趋势")
        self.lbl_live_rate = QLabel("↓ —  ↑ —")
        self.lbl_live_rate.setProperty("kind", "mono")
        self.lbl_live_rate.setStyleSheet("font-size: 13px; font-weight: 600; color: #93c5fd;")
        chart_card.add_header_widget(self.lbl_live_rate)
        self.chart = TrafficChart(max_points=90)
        self.chart.setMinimumHeight(240)
        chart_card.body.addWidget(self.chart, 1)

        # 次要连接指标压成一行内联富文本，不再单独画卡片
        self.lbl_conn_inline = QLabel("连接统计加载中…")
        self.lbl_conn_inline.setProperty("kind", "muted")
        self.lbl_conn_inline.setTextFormat(Qt.TextFormat.RichText)
        chart_card.body.addWidget(self.lbl_conn_inline)
        mid.addWidget(chart_card, 7)

        focus_card = Card("重点关注")
        self.focus_tabs = QTabWidget()
        self.focus_tabs.setDocumentMode(True)

        # Tab A：待处理风险 Top
        risk_w = QWidget()
        risk_lay = QVBoxLayout(risk_w)
        risk_lay.setContentsMargins(6, 8, 6, 6)
        self.risk_table = DataTable(["等级", "风险标题", "目标 IP"], multi=False, stretch_last=False)
        # 首列“等级/Severity”宽度兼顾英文表头（46px 会把 Severity 挤成残字）
        self.risk_table.set_default_widths([78, 230, 110])
        self.risk_table.horizontalHeader().setStretchLastSection(True)
        self.risk_table.doubleClicked.connect(lambda _i: self.ctx.navigate_requested.emit("intel"))
        risk_lay.addWidget(self.risk_table, 1)
        rbtn = make_button("查看全部风险台账 →", "ghost", on_click=lambda: self.ctx.navigate_requested.emit("intel"))
        rbtn.setFixedHeight(28)
        risk_lay.addWidget(rbtn)
        self.focus_tabs.addTab(risk_w, "安全风险")

        # Tab B：连接数最多进程
        proc_w = QWidget()
        proc_lay = QVBoxLayout(proc_w)
        proc_lay.setContentsMargins(6, 8, 6, 6)
        self.proc_table = DataTable(["进程名", "PID", "连接", "已建立"], multi=False, stretch_last=True)
        self.proc_table.set_default_widths([120, 58, 46, 56])
        self.proc_table.doubleClicked.connect(self._open_process_connections)
        proc_lay.addWidget(self.proc_table, 1)
        pbtn = make_button("打开完整连接列表 →", "ghost", on_click=lambda: self.ctx.navigate_requested.emit("connections"))
        pbtn.setFixedHeight(28)
        proc_lay.addWidget(pbtn)
        self.focus_tabs.addTab(proc_w, "进程连接排行")

        # Tab C：连接状态分布
        state_w = QWidget()
        state_lay = QVBoxLayout(state_w)
        state_lay.setContentsMargins(8, 8, 8, 8)
        self.state_widget = StateBreakdown()
        state_lay.addWidget(self.state_widget, 1)
        self.focus_tabs.addTab(state_w, "状态分布")

        focus_card.body.addWidget(self.focus_tabs, 1)
        mid.addWidget(focus_card, 5)
        self.root.addLayout(mid, 1)

        # 信号连接：情报或资产变化时同步刷新顶部数字与风险列表
        self.ctx.intel_changed.connect(self._refresh_intel_summary)
        self.ctx.hosts_bulk_changed.connect(self._refresh_intel_summary)
        self.ctx.host_streamed.connect(lambda _h: self._refresh_intel_summary())
        self.ctx.hosts_cleared.connect(self._refresh_intel_summary)
        self._refresh_intel_summary()
        QTimer.singleShot(120, self.refresh)

    def _refresh_intel_summary(self) -> None:
        """从情报池刷新设备数、风险数及默认风险关注列表（纯本地内存读取，快速）。"""

        try:
            devs = self.ctx.intel.list_devices()
            dev_n = len(devs)
            up_n = sum(1 for d in devs if d.get("status") == "up")
            self.hero_devices.setText(str(dev_n))
            self.hero_devices.setToolTip(f"主动确认在线 {up_n} 台，被动邻居线索 {dev_n - up_n} 台")

            open_findings = self.ctx.intel.list_findings(status="open")
            crit_high = sum(1 for f in open_findings if f.severity in ("critical", "high"))
            self.hero_risk.setText(str(len(open_findings)))
            if crit_high > 0:
                self.hero_risk.setStyleSheet("font-size: 30px; font-weight: 700; color: #f87171;")
            elif open_findings:
                self.hero_risk.setStyleSheet("font-size: 30px; font-weight: 700; color: #fbbf24;")
            else:
                self.hero_risk.setStyleSheet("font-size: 30px; font-weight: 700; color: #f8fafc;")

            sev_short = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示"}
            sev_col = {"critical": "#f87171", "high": "#fb923c", "medium": "#fbbf24", "low": "#60a5fa", "info": "#94a3b8"}
            top = sorted(open_findings, key=lambda f: ({"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(f.severity, 0), f.cvss or 0), reverse=True)[:12]
            self.risk_table.set_rows([[sev_short.get(f.severity, f.severity), f.title[:40], f.host] for f in top], preserve_selection_col=None)
            from PySide6.QtGui import QColor

            for r, f in enumerate(top):
                it = self.risk_table.item(r, 0)
                if it:
                    it.setForeground(QColor(sev_col.get(f.severity, "#94a3b8")))
            if not top:
                self.risk_table.set_rows([["—", "暂无活动风险记录，可前往多工具漏洞扫描发起检测", ""]], preserve_selection_col=None)
        except Exception:
            pass

    # ---------------- 生命周期与刷新 ----------------

    def on_show(self) -> None:
        self.timer.start()
        self.refresh()

    def on_hide(self) -> None:
        self.timer.stop()

    def refresh(self) -> None:
        """后台采样一次网卡速率与系统连接摘要，不阻塞 UI。"""

        if self._busy:
            return
        self._busy = True
        interval_ms = max(1000, int(self.ctx.settings.get("refresh_interval_ms", 3000)))
        if self.timer.interval() != interval_ms:
            self.timer.setInterval(interval_ms)

        def work(_prog, _cancel):
            inv = self.ctx.inventory
            ifaces = inv.get_interfaces()
            conns = inv.get_connections()
            summary = inv.connection_summary(conns)
            return ifaces, summary

        def done(result) -> None:
            self._busy = False
            ifaces, summary = result
            total_up = sum(i.up_rate for i in ifaces)
            total_down = sum(i.down_rate for i in ifaces)
            self.hero_conns.setText(str(summary["total"]))
            self.chart.add_sample(total_up, total_down)
            self.lbl_live_rate.setText(f"↓ {format_rate(total_down)}   ↑ {format_rate(total_up)}")

            def num(n: int) -> str:
                return f"<b style='color:#e2e8f0;'>{n}</b>"

            self.lbl_conn_inline.setText(
                f"TCP {num(summary['tcp'])} &nbsp;·&nbsp; UDP {num(summary['udp'])} &nbsp;·&nbsp; "
                f"已建立 {num(summary['established'])} &nbsp;·&nbsp; 监听 {num(summary['listen'])} &nbsp;·&nbsp; "
                f"TIME_WAIT {num(summary['time_wait'])}"
            )
            self.state_widget.set_data(summary["states"])

            proc_rows = [
                (p["name"], int(p["pid"]), int(p["total"]), int(p["established"]))
                for p in summary["top_processes"][:12]
            ]
            self.proc_table.set_rows(proc_rows, preserve_selection_col=1)
            self._top_proc_names = [p["name"] for p in summary["top_processes"][:12]]

            primary = self.ctx.inventory.primary_interface(ifaces)
            if primary:
                dns = ", ".join(primary.dns[:2]) or "—"
                self.lbl_iface_info.setText(
                    f"主网卡 {primary.name} · IPv4 {', '.join(primary.ipv4[:1]) or '—'} · "
                    f"网关 {primary.gateway or '—'} · DNS {dns}"
                )
        self.run_task(work, on_result=done, on_error=lambda _m: setattr(self, "_busy", False))

    def _open_process_connections(self, index) -> None:
        row = index.row()
        item = self.proc_table.item(row, 0)
        self.ctx.navigate_requested.emit("connections")
        if item:
            self.ctx.log_message.emit(f"可在连接与接口页按进程名过滤：{item.text()}")

    def query_public_ip(self) -> None:
        """按需查询公网出口 IP（会访问外部 api.ipify.org，因此不自动执行）。"""

        self.lbl_public_ip.setText("公网出口：查询中…")

        def work(_p, _c):
            import urllib.request

            req = urllib.request.Request("https://api.ipify.org?format=text", headers={"User-Agent": "NetScope/1.2"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                text = resp.read(128).decode("utf-8", errors="ignore").strip()
            import ipaddress

            ipaddress.ip_address(text)
            return text

        def done(ip: str) -> None:
            loc = "内网/非公网地址" if is_local_or_private_ip(ip) else "公网出口"
            self.lbl_public_ip.setText(f"{ip} ({loc})")

        self.run_task(work, on_result=done, on_error=lambda m: self.lbl_public_ip.setText(f"公网查询失败：{m[:18]}"))
