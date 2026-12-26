from __future__ import annotations

import time
import webbrowser
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from ...config import HISTORY_DIR
from ...intel_reports import export_findings, export_global_intel_report
from ...models import HostInfo
from ...utils import ip_sort_key, open_path_in_explorer
from ..base_page import BasePage, safe_running
from ..i18n_qt import original_text
from ..finding_widgets import FindingBrowserWidget
from ..widgets import Card, DataTable, StatCard, choose_save_path, make_button, make_check


class IntelSummaryPage(BasePage):
    page_title = "情报汇总中心"
    page_subtitle = "自动收集各页面扫描、历史报告、本机上下文与邻居线索 · 跨工具去重 · 变化追踪与综合分析"

    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, parent)
        self._collect_worker = None
        self._filtered_assets: list[dict] = []

        # 顶部操作卡：两行紧凑布局，唯一主按钮“立即汇总收集”，导出与维护统一收进下拉菜单
        top_card = Card()
        top_card.body.setContentsMargins(14, 10, 14, 10)
        top_card.body.setSpacing(8)
        r1 = QHBoxLayout()
        r1.setSpacing(8)
        self.collect_btn = make_button("立即汇总收集", "primary", "refresh", self.collect_existing_info)
        self.collect_btn.setToolTip("立即收集本机接口/监听/ARP 邻居上下文与历史目录中的扫描报告")
        r1.addWidget(self.collect_btn)
        self.auto_cb = make_check("自动吸收各页新扫描结果", True, "关闭后情报池仍保留已有数据，但新扫描结果不再自动追加（手动导入不受影响）")
        self.auto_cb.toggled.connect(self._toggle_auto)
        r1.addWidget(self.auto_cb)
        r1.addSpacing(6)

        r1.addWidget(make_button("导入报告", "ghost", "folder", self.import_files))
        r1.addWidget(make_button("导入文件夹", "ghost", on_click=self.import_folder))
        r1.addWidget(make_button("同步到主机发现列表", "ghost", on_click=self.sync_to_hosts_page))
        r1.addStretch(1)

        export_menu = QMenu(self)
        export_btn = make_button("导出报告")
        export_menu.addAction("导出 HTML 综合分析报告", lambda: self.export_report("html"))
        export_menu.addAction("导出 JSON 全量情报", lambda: self.export_report("json"))
        export_menu.addAction("导出 CSV 风险台账", lambda: self.export_report("csv"))
        export_btn.setMenu(export_menu)
        r1.addWidget(export_btn)

        menu = QMenu(self)
        more_btn = make_button("数据维护")
        menu.addAction("清空漏洞风险台账（保留资产与备注）", self._clear_findings)
        menu.addAction("重置全部持久情报库（二次确认）", self._clear_all)
        more_btn.setMenu(menu)
        r1.addWidget(more_btn)
        top_card.body.addLayout(r1)

        pr = QHBoxLayout()
        pr.setSpacing(8)
        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedWidth(180)
        self.progress_bar.setFixedHeight(12)
        self.progress_bar.setValue(0)
        pr.addWidget(self.progress_bar)
        self.status_label = QLabel("后台自动收集已就绪（启动时自动汇总，此后实时吸收各页扫描结果）。")
        self.status_label.setProperty("kind", "muted")
        self.status_label.setStyleSheet("font-size: 11px;")
        pr.addWidget(self.status_label, 1)
        top_card.body.addLayout(pr)
        self.root.addWidget(top_card)

        # KPI 卡片 4 张核心指标（其他次级统计并入副标题，风险仅在非零时告警着色）
        kg = QGridLayout()
        kg.setSpacing(10)
        self.k_dev = StatCard("汇聚设备总数", "", "network")
        self.k_risk = StatCard("去重活动风险", "", "shield")
        self.k_cross = StatCard("多工具交叉确认", "", "layers")
        self.k_ports = StatCard("开放端口类型", "", "ports")
        for i, c in enumerate((self.k_dev, self.k_risk, self.k_cross, self.k_ports)):
            kg.addWidget(c, 0, i)
        self.root.addLayout(kg)

        # 中间洞察 + 排行
        mid = QHBoxLayout()
        mid.setSpacing(10)
        ins_card = Card("自动情报分析与处置优先级", "根据当前汇聚数据实时生成，引用具体 IP 与数量")
        self.net_ctx_lbl = QLabel("")
        self.net_ctx_lbl.setProperty("kind", "muted")
        ins_card.add_header_widget(self.net_ctx_lbl)
        self.insight_view = QPlainTextEdit()
        self.insight_view.setReadOnly(True)
        self.insight_view.setStyleSheet("font-size: 12px;")
        self.insight_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.insight_view.setMinimumHeight(155)
        ins_card.body.addWidget(self.insight_view)
        mid.addWidget(ins_card, 5)

        tp_card = Card("内网常见端口 Top")
        self.top_ports_table = DataTable(["端口", "服务", "设备数"], multi=False, stretch_last=True)
        self.top_ports_table.set_default_widths([52, 96, 54])
        tp_card.body.addWidget(self.top_ports_table)
        mid.addWidget(tp_card, 3)

        th_card = Card("风险密度最高设备")
        self.top_risk_table = DataTable(["IP / 名称", "严+高", "分值"], multi=False, stretch_last=True)
        self.top_risk_table.set_default_widths([104, 46, 56])
        self.top_risk_table.doubleClicked.connect(self._jump_risk_host)
        th_card.body.addWidget(self.top_risk_table)
        mid.addWidget(th_card, 4)
        self.root.addLayout(mid, 0)

        # 底部 4 个视图标签
        self.tabs = QTabWidget()
        self.root.addWidget(self.tabs, 1)

        # Tab 1 综合资产
        t1 = QWidget()
        t1_l = QVBoxLayout(t1)
        t1_l.setContentsMargins(8, 8, 8, 8)
        f1 = QHBoxLayout()
        self.asset_search = QLineEdit()
        self.asset_search.setPlaceholderText("搜索 IP、自定义名称、主机名、MAC、厂商、系统或开放端口…")
        self.asset_search.textChanged.connect(self._load_assets_table)
        f1.addWidget(self.asset_search, 2)
        self.asset_filter = QComboBox()
        self.asset_filter.addItems(["全部设备", "仅主动在线", "仅被动邻居线索", "有严重/高危风险", "Windows 设备", "网络/路由设备"])
        self.asset_filter.currentTextChanged.connect(self._load_assets_table)
        f1.addWidget(self.asset_filter)
        self.asset_count_lbl = QLabel("")
        self.asset_count_lbl.setProperty("kind", "muted")
        f1.addWidget(self.asset_count_lbl)
        t1_l.addLayout(f1)

        self.asset_table = DataTable(
            ["IP", "自定义名称", "主机名", "MAC / 厂商", "操作系统", "状态", "开放端口", "严重+高危", "活动风险", "最近入库"],
            multi=False, stretch_last=False,
        )
        self.asset_table.set_default_widths([118, 105, 118, 178, 190, 76, 150, 96, 90, 110])
        self.asset_table.horizontalHeader().setStretchLastSection(True)
        self.asset_table.doubleClicked.connect(self._open_asset_device)
        self.asset_table.add_extra_action("在设备分析台中打开", self._open_selected_assets)
        self.asset_table.add_extra_action("多工具漏洞扫描此主机", self._vuln_selected_assets)
        self.asset_table.add_extra_action("导出该设备 HTML 报告", self._export_selected_asset)
        t1_l.addWidget(self.asset_table, 1)
        self.tabs.addTab(t1, "综合资产总表")

        # Tab 2 风险台账
        t2 = QWidget()
        t2_l = QVBoxLayout(t2)
        t2_l.setContentsMargins(8, 8, 8, 8)
        self.fbrowser = FindingBrowserWidget(self.ctx)
        t2_l.addWidget(self.fbrowser)
        self.tabs.addTab(t2, "跨工具风险台账")

        # Tab 3 来源追溯
        t3 = QWidget()
        t3_l = QVBoxLayout(t3)
        t3_l.setContentsMargins(8, 8, 8, 8)
        sbar = QHBoxLayout()
        sbar.addWidget(make_button("重新导入选中报告文件", on_click=self._reimport_selected_source))
        sbar.addWidget(make_button("打开报告所在目录", icon_name="folder", on_click=self._open_source_folder))
        sbar.addStretch(1)
        sbar.addWidget(make_button("查看历史扫描目录", on_click=lambda: open_path_in_explorer(HISTORY_DIR)))
        t3_l.addLayout(sbar)
        self.src_table = DataTable(["来源说明", "类型", "主机数", "风险条目", "导入时间", "原始文件路径"], multi=False, stretch_last=True)
        self.src_table.set_default_widths([310, 95, 65, 70, 135, 430])
        t3_l.addWidget(self.src_table)
        self.tabs.addTab(t3, "来源与历史证据")

        # Tab 4 时间线
        t4 = QWidget()
        t4_l = QVBoxLayout(t4)
        t4_l.setContentsMargins(8, 8, 8, 8)
        self.tl_search = QLineEdit()
        self.tl_search.setPlaceholderText("过滤 IP、事件内容（如 MAC、端口、交叉确认、状态变更）…")
        self.tl_search.textChanged.connect(self._load_timeline_table)
        t4_l.addWidget(self.tl_search)
        self.tl_table = DataTable(["时间", "IP", "类型", "事件详情"], multi=False, stretch_last=True)
        self.tl_table.set_default_widths([140, 115, 62, 760])
        self.tl_table.doubleClicked.connect(lambda idx: self._tl_jump_device(idx.row()))
        t4_l.addWidget(self.tl_table)
        self.tabs.addTab(t4, "全局变更时间线")

        # intel_changed 统一经 400ms 单发定时器防抖合并，且页面不可见时不做无谓表格重建（切回时自动补刷新）
        self._ever_loaded = False
        self._pending_refresh = False
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setSingleShot(True)
        self._refresh_timer.setInterval(400)
        self._refresh_timer.timeout.connect(self.refresh_all)
        self.ctx.intel_changed.connect(self._on_intel_changed)
        self.ctx.env_probe_changed.connect(self._on_intel_changed)  # 后台探测完成信号复用同一防抖刷新入口
        self.refresh_all()

    # ---------------- 刷新各视图 ----------------

    def _on_intel_changed(self) -> None:
        """接收情报变更信号：不可见时只打脏标记并延迟刷新，可见时走防抖定时器。"""

        if not self.isVisible() and self._ever_loaded:
            self._pending_refresh = True
            return
        self._refresh_timer.start()

    def on_show(self) -> None:
        # 切回本页时若有积压变更则立即刷新，保证数据最新
        if self._pending_refresh or not self._ever_loaded:
            self._pending_refresh = False
            self.refresh_all()

    def refresh_all(self) -> None:
        # 不可见且已完成过首次加载时跳过耗时重建（保留 _pending_refresh 供 on_show 补刷）
        if self._ever_loaded and not self.isVisible() and self._pending_refresh:
            return
        self._ever_loaded = True
        self._pending_refresh = False
        s = self.ctx.intel.analysis_summary()
        self.k_dev.set_value(s["devices_total"], f"在线 {s['online_confirmed']} · 被动 {s['passive_clues']} · 有 MAC {s['with_mac']}")
        self.k_ports.set_value(s["unique_open_ports"], f"端口绑定总计 {s['total_open_port_bindings']} 个")
        hc = s["findings_by_severity"].get("critical", 0) + s["findings_by_severity"].get("high", 0)
        self.k_risk.set_value(s["findings_active"], f"严重+高危 {hc} · 已忽略 {s['findings_ignored']}")
        # 颜色只给真正需要注意的状态：有高危用红，仅有中低风险用琥珀，无风险保持默认近白
        self.k_risk.set_value_color("#f87171" if hc > 0 else ("#fbbf24" if s["findings_active"] > 0 else None))
        self.k_cross.set_value(s["findings_cross_validated"], f"高置信验证 {s['findings_confirmed_active']} · 来源报告 {s['source_files_matched']} 份")

        nctx = s.get("network_context", {})
        self.net_ctx_lbl.setText(f"本机 {nctx.get('primary_ip') or '—'} · 网关 {nctx.get('gateway') or '—'}")
        self.insight_view.setPlainText("\n\n".join(f"{i}. {txt}" for i, txt in enumerate(s.get("insights", []), 1)))

        self.top_ports_table.set_rows([[x["port"], x["service"], x["count"]] for x in s.get("top_ports", [])[:8]], preserve_selection_col=None)
        self.top_risk_table.set_rows([[f"{x['ip']}" + (f" ({x['label'][:10]})" if x.get("label") else ""), x["critical"] + x["high"], round(x["score"], 1)] for x in s.get("top_risk_hosts", []) if x.get("score", 0) > 0], preserve_selection_col=None)
        self._top_risk_ips = [x["ip"] for x in s.get("top_risk_hosts", []) if x.get("score", 0) > 0]

        self._load_assets_table()
        self._load_sources_table()
        self._load_timeline_table()

    def _load_assets_table(self) -> None:
        q = self.asset_search.text().strip().lower()
        mode = original_text(self.asset_filter)
        out = []
        for d in self.ctx.intel.list_devices():
            if mode == "仅主动在线" and d["status"] != "up":
                continue
            if mode == "仅被动邻居线索" and d["status"] == "up":
                continue
            if mode == "有严重/高危风险" and d["risk_high_crit"] <= 0:
                continue
            if mode == "Windows 设备" and "windows" not in f"{d['os_name']}".lower():
                continue
            if mode == "网络/路由设备" and not any(k in f"{d['os_name']} {d['device_type']}" for k in ("路由", "网络设备", "嵌入式", "网关")):
                continue
            ports_txt = ", ".join(map(str, d["open_ports"][:10])) + (f" (+{len(d['open_ports']) - 10})" if len(d["open_ports"]) > 10 else "")
            hay = f"{d['ip']} {d['custom_name']} {d['hostname']} {d['mac']} {d['vendor']} {d['os_name']} {' '.join(map(str, d['open_ports']))}".lower()
            if q and q not in hay:
                continue
            out.append((d, ports_txt or "—"))
        self._filtered_assets = [x[0] for x in out]
        self.asset_count_lbl.setText(f"显示 {len(out)} 台")

        rows = []
        for d, ptxt in out:
            rc = d["risk_counts"]
            st = "在线" if d["status"] == "up" else "被动线索"
            rows.append([
                (d["ip"], ip_sort_key(d["ip"])), d["custom_name"] or "—", d["hostname"] or "—",
                f"{d['mac'] or '—'}" + (f" ({d['vendor'][:12]})" if d["vendor"] else ""),
                (d["os_name"] or "—") + (f" ({d['os_confidence_label']})" if d["os_confidence_label"] else ""),
                st, ptxt, d["risk_high_crit"], d["risk_open"], time.strftime("%m-%d %H:%M", time.localtime(d["last_seen"])),
            ])
        self.asset_table.set_rows(rows, preserve_selection_col=0)
        for r in range(self.asset_table.rowCount()):
            c0 = self.asset_table.item(r, 0)
            ip = c0.text() if c0 else ""
            match = next((x for x in self._filtered_assets if x["ip"] == ip), None)
            if match and match["risk_high_crit"] > 0:
                self.asset_table.item(r, 7).setForeground(QColor("#f87171"))
            if match and match["status"] != "up":
                self.asset_table.item(r, 5).setForeground(QColor("#fbbf24"))

    def _load_sources_table(self) -> None:
        rows = []
        for s in self.ctx.intel.source_file_list()[:150]:
            rows.append([
                s.get("label", "")[:60], s.get("kind", ""), s.get("hosts", "—"), s.get("findings", "—"),
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.get("ts", 0))), s.get("path", ""),
            ])
        self.src_table.set_rows(rows, preserve_selection_col=None)

    def _load_timeline_table(self) -> None:
        q = self.tl_search.text().strip().lower()
        kind_cn = {"info": "信息", "alert": "告警", "change": "变化", "risk": "风险"}
        rows = []
        for e in self.ctx.intel.all_timeline_events(300):
            txt = e.get("text", "")
            if q and q not in f"{e.get('ip')} {txt} {e.get('label')}".lower():
                continue
            rows.append([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.get("ts", 0))), e.get("ip", ""), kind_cn.get(e.get("kind"), e.get("kind", "")), txt])
        self.tl_table.set_rows(rows, preserve_selection_col=None)

    # ---------------- 交互动作 ----------------

    def _toggle_auto(self, checked: bool) -> None:
        self.ctx.auto_intel_enabled = checked
        self.status_label.setText("自动吸收已开启。" if checked else "自动吸收已暂停（手动导入仍可用）。")

    def _selected_asset_ips(self, rows: list[int] | None = None) -> list[str]:
        if rows is None:
            rows = self.asset_table.selected_row_indices()
        ips = []
        for r in rows:
            it = self.asset_table.item(r, 0)
            if it:
                ips.append(it.text())
        return ips

    def _open_asset_device(self, index) -> None:
        it = self.asset_table.item(index.row(), 0)
        if it:
            self.ctx.device_requested.emit(it.text())

    def _open_selected_assets(self, rows: list[int]) -> None:
        ips = self._selected_asset_ips(rows)
        if ips:
            self.ctx.device_requested.emit(ips[0])

    def _vuln_selected_assets(self, rows: list[int]) -> None:
        ips = self._selected_asset_ips(rows)
        if ips:
            self.ctx.vuln_requested.emit(" ".join(ips), True)

    def _export_selected_asset(self, rows: list[int]) -> None:
        from ...intel_reports import export_device_report

        ips = self._selected_asset_ips(rows)
        if not ips:
            return
        ip = ips[0]
        full = self.ctx.intel.get_host_full(ip)
        save = choose_save_path(self, f"device_{ip}_{time.strftime('%Y%m%d')}.html", "HTML 设备报告 (*.html)")
        if not save:
            return

        def job():
            return export_device_report(full, self.ctx.intel.compare_ip_snapshots(ip), save, "html")

        def done(out) -> None:
            webbrowser.open(Path(out).as_uri())
            self.ctx.log_message.emit(f"已导出设备报告：{out}")

        self.run_export_async(job, label="导出设备报告", on_success=done)

    def _jump_risk_host(self, index) -> None:
        ips = getattr(self, "_top_risk_ips", [])
        if 0 <= index.row() < len(ips):
            self.ctx.device_requested.emit(ips[index.row()])

    def _tl_jump_device(self, row: int) -> None:
        it = self.tl_table.item(row, 1)
        if it:
            self.ctx.device_requested.emit(it.text())

    def _reimport_selected_source(self) -> None:
        rows = self.src_table.selected_row_indices()
        if not rows:
            QMessageBox.information(self, "请选择报告", "请先在表格里选中一行报告文件。")
            return
        paths = [
            (self.src_table.item(r, 5).text() if self.src_table.item(r, 5) else "")
            for r in rows
        ]

        def job(_p, _c):
            # XML/JSON 解析与入库放到后台 worker 线程执行，避免多选大型报告时在主线程卡住
            ok, fail = 0, 0
            for p in paths:
                try:
                    self.ctx.intel.import_report_file(p, source_kind="reimport", save=False)
                    ok += 1
                except Exception:
                    fail += 1
            self.ctx.intel.flush()
            return ok, fail

        def done(res) -> None:
            self.ctx.schedule_intel_signal()
            self.refresh_all()
            QMessageBox.information(self, "重新导入完成", f"成功 {res[0]} 个，失败 {res[1]} 个（已自动与已有数据去重合并）。")

        self.run_task(job, on_result=done, on_error=lambda m: QMessageBox.warning(self, "重新导入异常", m))

    def _open_source_folder(self) -> None:
        rows = self.src_table.selected_row_indices()
        if rows:
            it = self.src_table.item(rows[0], 5)
            if it and it.text():
                open_path_in_explorer(Path(it.text()).parent)

    def _after_cleared(self, _res=None) -> None:
        # 后台清空并落盘完成后回主线程刷新
        self.ctx.intel_changed.emit()
        self.refresh_all()

    def _clear_findings(self) -> None:
        if self.ctx.confirm_risk(self, "清空风险台账确认", ["将清空情报库中的全部漏洞风险记录（资产、快照和备注保留）。此操作不可撤销，建议先导出 CSV/HTML 备份。"], "确认清空风险台账"):
            # clear_persistent_findings 会立即 flush 写盘：放到后台串行队列
            self.ctx.submit_intel_task(self.ctx.intel.clear_persistent_findings, on_done=self._after_cleared)

    def _clear_all(self) -> None:
        if self.ctx.confirm_risk(self, "重置持久情报库确认", ["将清空全部持久化情报数据：资产、快照、自定义名称备注、时间线和风险记录。建议先导出备份。"], "我已了解，确认重置全部情报库"):
            # clear_all_persistent 会立即 flush 写盘：放到后台串行队列
            self.ctx.submit_intel_task(self.ctx.intel.clear_all_persistent, on_done=self._after_cleared)

    # ---------------- 收集与导入后台任务 ----------------

    def collect_existing_info(self) -> None:
        if safe_running(self._collect_worker):
            QMessageBox.information(self, "正在收集", "后台收集任务正在执行中。")
            return

        def job(prog, cancel):
            r1 = self.ctx.intel.ingest_local_context(self.ctx.inventory, self.ctx.oui)
            prog(25, f"本机上下文收集完成：ARP 邻居 {r1.get('arp_neighbors_total', 0)} 条（新增被动线索 {r1.get('new_passive_clues', 0)} 条）。正在读取历史扫描报告…")
            r2 = self.ctx.intel.ingest_existing_reports(
                force=False,
                progress_cb=lambda p, m: prog(25 + int(p * 0.75), m),
                cancel_event=cancel,
            )
            return r1, r2

        self.progress_bar.setValue(2)
        self._collect_worker = self.run_task(
            job,
            on_result=lambda res: (
                self.ctx.schedule_intel_signal(), self.ctx.intel_changed.emit(), self.refresh_all(),
                self.progress_bar.setValue(100),
                self.status_label.setText(
                    f"收集完成：ARP 邻居累计 {res[0].get('arp_neighbors_total', 0)} 条，历史报告新导入 {res[1].get('imported_files', 0)} 个（跳过未变 {res[1].get('skipped_files', 0)} 个）。"
                ),
            ),
            on_progress=lambda p, m: (self.progress_bar.setValue(p), self.status_label.setText(m)),
            on_error=lambda m: QMessageBox.warning(self, "自动收集异常", m),
        )

    def import_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(self, "选择扫描报告文件（可多选）", "", "扫描报告 (*.xml *.json);;所有文件 (*.*)")
        if not files:
            return

        def job(prog, _c):
            ok, fail = [], []
            for i, fp in enumerate(files):
                prog(int(i / len(files) * 100), f"正在导入 {Path(fp).name}…")
                try:
                    ok.append(self.ctx.intel.import_report_file(fp, source_kind="manual_intel_import", save=False)["label"])
                except Exception as exc:
                    fail.append(f"{Path(fp).name}: {str(exc)[:90]}")
            self.ctx.intel.flush()
            return ok, fail

        def done(res):
            self.ctx.intel_changed.emit()
            self.refresh_all()
            QMessageBox.information(self, "报告导入完成", f"成功导入 {len(res[0])} 个报告。\n\n" + ("\n".join(res[0][:6]) if res[0] else "") + (("\n\n失败提示：\n" + "\n".join(res[1][:5])) if res[1] else ""))

        self.run_task(job, on_result=done, on_progress=lambda p, m: self.status_label.setText(m))

    def import_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "选择包含扫描报告的文件夹")
        if not folder:
            return

        def job(prog, _c):
            return self.ctx.intel.import_folder(folder, progress_cb=prog)

        def done(r):
            self.ctx.intel_changed.emit()
            self.refresh_all()
            QMessageBox.information(self, "批量导入完成", f"文件夹内发现 {r['total']} 个 XML/JSON 文件：成功导入报告 {r['imported']} 个（跳过非报告文件 {r['skipped']} 个），合计汇总主机 {r['hosts']} 台次、风险条目 {r['findings']} 条。")

        self.run_task(job, on_result=done, on_progress=lambda p, m: self.status_label.setText(m))

    def sync_to_hosts_page(self) -> None:
        hs: list[HostInfo] = []
        for d in self.ctx.intel.list_devices():
            hi = self.ctx.intel.get_host_info(d["ip"])
            if hi:
                hi.status = "up" if d["status"] == "up" else d["status"]
                hs.append(hi)
        if not hs:
            QMessageBox.information(self, "情报池为空", "当前情报池还没有设备，先运行自动收集或扫描。")
            return
        # 直接更新当前会话主机表，不走自动吸收重复写回
        self.ctx.auto_intel_enabled = False
        try:
            self.ctx.merge_hosts_bulk(hs, label="从情报库同步", ports_observed=False, snapshot=False)
        finally:
            self.ctx.auto_intel_enabled = self.auto_cb.isChecked()
        self.ctx.hosts_bulk_changed.emit()
        self.ctx.navigate_requested.emit("hosts")
        self.ctx.log_message.emit(f"已将情报库中 {len(hs)} 台设备同步到“内网主机发现”列表。")

    def export_report(self, fmt: str) -> None:
        ext = "html" if fmt == "html" else fmt
        filt = {"html": "HTML 综合分析报告 (*.html)", "json": "JSON 全量数据 (*.json)", "csv": "CSV 风险台账 (*.csv)"}[fmt]
        path = choose_save_path(self, f"netscope_intel_{time.strftime('%Y%m%d_%H%M%S')}.{ext}", filt)
        if not path:
            return
        self.status_label.setText("正在后台生成综合情报报告…")

        def job():
            # 全量统计 + 列表提取 + HTML/JSON/CSV 拼装写盘全部放到后台 worker，数据量大时不卡主线程
            summary = self.ctx.intel.analysis_summary()
            devices = self.ctx.intel.list_devices()
            findings = self.ctx.intel.list_findings(status="all")
            sources = self.ctx.intel.source_file_list()
            return export_global_intel_report(summary, devices, findings, sources, path, fmt)

        def done(out) -> None:
            self.status_label.setText(f"已导出综合报告：{out}")
            self.ctx.log_message.emit(f"情报综合报告已导出：{out}")
            if fmt == "html":
                webbrowser.open(Path(out).as_uri())

        def err(msg: str) -> None:
            self.status_label.setText(f"综合报告导出失败：{msg[:80]}")
            QMessageBox.warning(self, "导出失败", msg)

        self.run_export_async(job, label="导出综合情报报告", on_success=done, on_error=err)
