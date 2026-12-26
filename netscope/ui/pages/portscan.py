from __future__ import annotations

import time

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (
    QComboBox,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QSpinBox,
)

from ...models import HostInfo, PortInfo
from ...ports import SERVICE_DB, scan_tcp_ports
from ...reports import export_ports
from ...utils import format_duration, is_local_or_private_ip, parse_port_spec, parse_targets
from ..base_page import BasePage
from ..widgets import Card, DataTable, Pill, choose_save_path, make_button, make_check

PRESET_ITEMS = [
    ("常用 Top 32 端口（快速）", "top32"),
    ("Nmap 频率 Top 100 端口", "top100"),
    ("Nmap 频率 Top 1000 端口", "top1000"),
    ("全部 TCP 端口 1-65535", "all"),
    ("自定义端口列表", "custom"),
]


class PortScanPage(BasePage):
    page_title = "端口扫描器"
    page_subtitle = "无需管理员的高并发 TCP Connect 扫描：实时开放端口、Banner 抓取与二次复核"

    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, parent)
        self._worker = None
        self.results: dict[tuple[str, int], PortInfo] = {}
        self.filtered_keys: list[tuple[str, int]] = []
        self._scan_started = 0.0

        self.flush_timer = QTimer(self)
        self.flush_timer.setSingleShot(True)
        self.flush_timer.setInterval(90)
        self.flush_timer.timeout.connect(self._refresh_table)

        cfg_card = Card("端口扫描参数", "TCP Connect 扫描无需 Npcap/管理员权限；已内置滑动窗口限速与二次复核降低漏报")
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(8)

        grid.addWidget(QLabel("目标 IP / 域名"), 0, 0)
        self.target_edit = QLineEdit()
        # allow_wait=False：主线程只读后台缓存；本机网关尚未识别完成时先留空占位（不阻塞），后台完成经 env_probe_changed 自动补填
        primary = self.ctx.inventory.primary_interface(self.ctx.inventory.get_interfaces(allow_wait=False))
        gw_text = primary.gateway if primary and primary.gateway else ""
        self._gw_autofilled = not gw_text  # 用户未手动修改前，后台识别到网关可自动补填
        self._gw_ready = bool(gw_text)
        if gw_text:
            self.target_edit.setText(gw_text)
            self.target_edit.setPlaceholderText("单个或多个目标（如 192.168.0.1, 192.168.0.20-30），最多 256 个目标")
        else:
            self.target_edit.setPlaceholderText("正在后台识别本机网关…（也可直接输入目标 IP / 域名）")
        self.target_edit.textEdited.connect(self._on_target_edited)
        self.ctx.env_probe_changed.connect(self._fill_gateway_when_ready)
        grid.addWidget(self.target_edit, 0, 1, 1, 4)

        grid.addWidget(QLabel("端口范围"), 1, 0)
        self.preset_combo = QComboBox()
        for label, pid in PRESET_ITEMS:
            self.preset_combo.addItem(label, pid)
        self.preset_combo.setCurrentIndex(1)
        self.preset_combo.currentIndexChanged.connect(self._on_preset_change)
        grid.addWidget(self.preset_combo, 1, 1)

        grid.addWidget(QLabel("自定义端口"), 1, 2)
        self.ports_edit = QLineEdit("22,80,443,445,3389,8080,8443")
        self.ports_edit.setPlaceholderText("如 22,80,443,8000-8010")
        grid.addWidget(self.ports_edit, 1, 3, 1, 2)

        cfg_card.body.addLayout(grid)
        self._on_preset_change()

        # 并发/超时/Banner 选项收入默认收起的高级面板，让端口结果表拿到更多首屏空间
        from PySide6.QtWidgets import QHBoxLayout

        from ..widgets import CollapsibleSection

        self.concurrency_spin = QSpinBox()
        self.concurrency_spin.setRange(1, 1000)
        self.concurrency_spin.setValue(int(ctx.settings.get("port_concurrency", 200)))
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(100, 5000)
        self.timeout_spin.setSingleStep(50)
        self.timeout_spin.setSuffix(" ms")
        self.timeout_spin.setValue(int(ctx.settings.get("port_timeout_ms", 650)))
        self.banner_cb = make_check("抓取服务 Banner / HTTP 标题 / RDP 协商信息", True)

        self.adv_section = CollapsibleSection("并发、超时与 Banner 选项", expanded=False)
        ar = QHBoxLayout()
        l1 = QLabel("全局并发")
        l1.setProperty("kind", "muted")
        ar.addWidget(l1)
        ar.addWidget(self.concurrency_spin)
        l2 = QLabel("连接超时")
        l2.setProperty("kind", "muted")
        ar.addWidget(l2)
        ar.addWidget(self.timeout_spin)
        ar.addSpacing(12)
        ar.addWidget(self.banner_cb)
        ar.addStretch(1)
        self.adv_section.add_layout(ar)
        self.concurrency_spin.valueChanged.connect(self._sync_adv_summary)
        self.timeout_spin.valueChanged.connect(self._sync_adv_summary)
        self.banner_cb.toggled.connect(self._sync_adv_summary)
        self._sync_adv_summary()
        cfg_card.body.addWidget(self.adv_section)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.start_btn = make_button("开始扫描端口", "primary", "ports", self.start_scan)
        self.stop_btn = make_button("停止", "danger", "stop", self.stop_scan)
        self.stop_btn.setEnabled(False)
        btn_row.addWidget(self.start_btn)
        btn_row.addWidget(self.stop_btn)
        btn_row.addWidget(make_button("Nmap 复核开放端口 (-sV)", "", "nmap", self.verify_with_nmap))
        btn_row.addStretch(1)
        btn_row.addWidget(make_button("清空结果", "ghost", on_click=self.clear_results))
        btn_row.addWidget(make_button("导出 CSV", "ghost", "export", lambda: self._export("csv")))
        btn_row.addWidget(make_button("导出 JSON", "ghost", "export", lambda: self._export("json")))
        cfg_card.body.addLayout(btn_row)

        prog_row = QHBoxLayout()
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(14)
        prog_row.addWidget(self.progress_bar, 1)
        self.status_label = QLabel("就绪。开放端口会实时显示在下方表格。")
        self.status_label.setProperty("kind", "muted")
        self.status_label.setStyleSheet("font-size: 11px;")
        prog_row.addWidget(self.status_label, 2)
        self.pill_open = Pill("开放 0", "ok")
        prog_row.addWidget(self.pill_open)
        cfg_card.body.addLayout(prog_row)
        self.root.addWidget(cfg_card)

        result_card = Card("端口扫描结果", "开放端口实时显示；双击端口可用 Nmap 对该端口做服务版本识别")
        filter_row = QHBoxLayout()
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("过滤 IP、端口号、服务名或 Banner 文本…")
        self.search_edit.textChanged.connect(self._refresh_table)
        filter_row.addWidget(self.search_edit)
        self.count_label = QLabel("0 条结果")
        self.count_label.setProperty("kind", "muted")
        filter_row.addWidget(self.count_label)
        result_card.body.addLayout(filter_row)

        self.table = DataTable(["目标 IP", "端口", "协议", "状态", "服务", "版本 / Banner / HTTP 标题", "响应(ms)"], multi=True, stretch_last=True)
        self.table.set_default_widths([130, 75, 58, 68, 115, 360, 85])
        self.table.doubleClicked.connect(self._on_double_port)
        self.table.add_extra_action("Nmap 服务识别此端口", self._nmap_for_rows)
        self.table.add_extra_action("在主机发现库中查找该 IP", self._jump_host)
        result_card.body.addWidget(self.table, 1)
        self.root.addWidget(result_card, 1)

    def configure_external(self, target: str, custom_ports: str = "", auto_start: bool = False) -> None:
        if target:
            self.target_edit.setText(target)
        if custom_ports:
            idx = self.preset_combo.findData("custom")
            self.preset_combo.setCurrentIndex(idx)
            self.ports_edit.setText(custom_ports)
        if auto_start:
            QTimer.singleShot(100, self.start_scan)

    def _sync_adv_summary(self) -> None:
        """更新折叠面板摘要：显示当前并发、超时和 Banner 开关状态。"""

        b = "抓取 Banner" if self.banner_cb.isChecked() else "不抓 Banner"
        self.adv_section.set_summary(f"并发 {self.concurrency_spin.value()} · 超时 {self.timeout_spin.value()}ms · {b}")

    def _on_target_edited(self, _text: str) -> None:
        # 用户手动编辑目标后，不再由后台探测结果自动覆盖
        self._gw_autofilled = False

    def _fill_gateway_when_ready(self) -> None:
        """本机网关后台识别完成后：若用户尚未编辑目标框，自动填入网关（主线程槽，只读内存缓存）。"""

        if self._gw_ready or not self._gw_autofilled or self.target_edit.text().strip():
            return
        primary = self.ctx.inventory.primary_interface(self.ctx.inventory.get_interfaces(allow_wait=False))
        gw = primary.gateway if primary and primary.gateway else ""
        if gw:
            self._gw_ready = True
            self.target_edit.setText(gw)
            self.target_edit.setPlaceholderText("单个或多个目标（如 192.168.0.1, 192.168.0.20-30），最多 256 个目标")

    def _on_preset_change(self) -> None:
        is_custom = self.preset_combo.currentData() == "custom"
        self.ports_edit.setEnabled(is_custom)
        if not is_custom:
            self.ports_edit.setToolTip("自定义端口仅在“自定义端口列表”模式下生效")
        else:
            self.ports_edit.setToolTip("支持逗号分隔与范围，如 22,80,443,1-1024")

    def _resolve_ports(self) -> list[int]:
        pid = self.preset_combo.currentData()
        if pid == "top32":
            return list(dict.fromkeys(SERVICE_DB.top_ports(32, "tcp")))[:32]
        if pid == "top100":
            return list(dict.fromkeys(SERVICE_DB.top_ports(100, "tcp")))[:100]
        if pid == "top1000":
            return list(dict.fromkeys(SERVICE_DB.top_ports(1000, "tcp")))[:1000]
        if pid == "all":
            return list(range(1, 65536))
        return parse_port_spec(self.ports_edit.text(), max_ports=65535)

    def start_scan(self) -> None:
        from ..base_page import safe_running

        if safe_running(self._worker):
            return
        try:
            targets = parse_targets(self.target_edit.text(), max_hosts=256)
            ports = self._resolve_ports()
        except ValueError as exc:
            QMessageBox.warning(self, "参数错误", str(exc))
            return

        if len(targets) * len(ports) > 30000 and len(targets) > 8:
            if not self.ctx.confirm_risk(self, "大规模端口扫描确认", [f"目标 {len(targets)} 个 × 端口 {len(ports)} 个 ≈ {len(targets) * len(ports):,} 次 TCP 连接尝试。请确认网络允许且规模合适。"]):
                return
        public_ips = [t for t in targets if not is_local_or_private_ip(t)]
        if public_ips:
            if not self.ctx.confirm_risk(self, "公网目标端口扫描确认", [f"目标包含非公网保留段地址：{', '.join(public_ips[:5])}。请确认拥有授权。"]):
                return
        if not self.ctx.require_authorization(self):
            return

        concurrency = self.concurrency_spin.value()
        timeout_s = self.timeout_spin.value() / 1000.0
        banners = self.banner_cb.isChecked()
        self._last_tested_ports = list(ports)
        self._last_targets_list = list(targets)

        self.results.clear()
        self.table.set_rows([])
        self.progress_bar.setValue(0)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self._scan_started = time.perf_counter()
        self.pill_open.set_tone("ok", "开放 0")
        self.status_label.setText(f"准备扫描 {len(targets)} 个目标 × {len(ports)} 个端口…")

        total_port_units = max(1, len(targets) * len(ports))

        def job(prog, cancel, emit):
            summaries = []
            for idx, ip in enumerate(targets):
                if cancel.is_set():
                    break
                base_pct = int(idx / len(targets) * 100)

                def sub_prog(local_pct: int, msg: str, _base=base_pct) -> None:
                    global_pct = min(99, int(_base + local_pct / max(1, len(targets))))
                    prog(global_pct, f"目标 {idx + 1}/{len(targets)} ({ip}) · {msg}")

                res = scan_tcp_ports(
                    ip,
                    ports,
                    concurrency=concurrency,
                    timeout=timeout_s,
                    banners=banners,
                    progress_cb=sub_prog,
                    cancel_event=cancel,
                    retry_pass=True,
                    on_open=lambda pinfo, _ip=ip: emit({"target": _ip, "port": pinfo}),
                )
                summaries.append(res)
            elapsed = time.perf_counter() - self._scan_started
            return {"summaries": summaries, "elapsed": elapsed, "cancelled": cancel.is_set(), "total_ports": len(ports), "targets": targets}

        self._worker = self.run_task(
            job,
            on_result=self._on_done,
            on_progress=lambda p, m: (self.progress_bar.setValue(p), self.status_label.setText(m)),
            on_error=self._on_err,
            pass_emitter=True,
            on_event=self._on_open_event,
        )
        self.ctx.log_message.emit(f"开始端口扫描：{len(targets)} 个目标，每目标 {len(ports)} 端口，并发 {concurrency}。")

    def stop_scan(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self.status_label.setText("正在停止（已确认的开放端口会保留）…")

    def _on_open_event(self, ev: dict) -> None:
        p: PortInfo = ev["port"]
        self.results[(ev["target"], p.port)] = p
        if not self.flush_timer.isActive():
            self.flush_timer.start()

    def _on_done(self, summary: dict) -> None:
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        # 汇总最终完整开放列表（即使某些端口在取消前刚确认）
        if not summary["cancelled"]:
            self.progress_bar.setValue(100)
        self.pill_open.set_tone("ok", f"开放 {len(self.results)}")
        target_n = len(summary["targets"])
        self.status_label.setText(
            f"{'已停止' if summary['cancelled'] else '扫描完成'}：{target_n} 个目标，发现 {len(self.results)} 个开放端口，耗时 {format_duration(summary['elapsed'])}（{summary['elapsed']:.1f}s）。"
        )
        # 端口扫描结果自动汇入全局资产库与情报池（附带精确测试端口集以区分关闭端口）
        hosts = []
        tested_map = {}
        tports = set(getattr(self, "_last_tested_ports", []))
        targets_list = getattr(self, "_last_targets_list", [])
        for ip in targets_list:
            plist = [p for (tip, _), p in self.results.items() if tip == ip]
            h = HostInfo(ip=ip, status="up" if plist else "unknown", sources=["端口扫描器"])
            for p in plist:
                h.upsert_port(p)
            hosts.append(h)
            tested_map[ip] = tports
        if hosts:
            self.ctx.merge_hosts_bulk(hosts, label="端口扫描器扫描", kind="portscan", ports_observed=True, snapshot=True, tested_ports_map=tested_map)
        self._refresh_table()

    def _on_err(self, msg: str) -> None:
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_label.setText(f"扫描出错：{msg}")
        QMessageBox.warning(self, "端口扫描异常", msg)

    def clear_results(self) -> None:
        self.results.clear()
        self.filtered_keys.clear()
        self.table.set_rows([])
        self.pill_open.set_tone("muted", "开放 0")
        self.count_label.setText("0 条结果")
        self.progress_bar.setValue(0)

    def _refresh_table(self) -> None:
        q = self.search_edit.text().strip().lower()
        rows = []
        keys: list[tuple[str, int]] = []
        for key in sorted(self.results.keys(), key=lambda k: (k[0], k[1])):
            p = self.results[key]
            ip = key[0]
            hay = f"{ip} {p.port} {p.protocol} {p.state} {p.service} {p.version_text} {p.banner}".lower()
            if q and q not in hay:
                continue
            keys.append(key)
            rows.append(
                [
                    (ip, key),
                    int(p.port),
                    p.protocol.upper(),
                    p.state,
                    p.service or "—",
                    p.version_text or "—",
                    p.latency_ms if p.latency_ms is not None else -1,
                ]
            )
        self.filtered_keys = keys
        self.table.set_rows(rows, preserve_selection_col=0)
        for r, key in enumerate(keys):
            lat = self.results[key].latency_ms
            item = self.table.item(r, 6)
            if item and lat is None:
                item.setText("—")
        self.pill_open.set_tone("ok", f"开放 {len(self.results)}")
        self.count_label.setText(f"显示 {len(keys)} / {len(self.results)} 个开放端口")

    def _key_for_row(self, row: int) -> tuple[str, int] | None:
        item = self.table.item(row, 0)
        key = item.data(Qt.ItemDataRole.UserRole) if item else None
        return key if isinstance(key, tuple) else None

    def _on_double_port(self, index) -> None:
        key = self._key_for_row(index.row())
        if key:
            self.ctx.nmap_requested.emit(key[0], "service", str(key[1]), True)

    def _nmap_for_rows(self, rows: list[int]) -> None:
        pairs = [self._key_for_row(r) for r in rows]
        pairs = [p for p in pairs if p is not None]
        if not pairs:
            return
        ips = sorted({p[0] for p in pairs})
        ports = sorted({p[1] for p in pairs})
        self.ctx.nmap_requested.emit(" ".join(ips), "service", ",".join(map(str, ports)), True)

    def _jump_host(self, rows: list[int]) -> None:
        if rows:
            key = self._key_for_row(rows[0])
            if key and key[0] in self.ctx.hosts:
                self.ctx.navigate_requested.emit("hosts")

    def verify_with_nmap(self) -> None:
        if not self.results:
            QMessageBox.information(self, "暂无结果", "当前还没有已发现的开放端口可供 Nmap 复核。")
            return
        by_ip: dict[str, list[int]] = {}
        for (ip, port) in self.results.keys():
            by_ip.setdefault(ip, []).append(port)
        ips = sorted(by_ip.keys())
        ports = sorted({p for plist in by_ip.values() for p in plist})
        self.ctx.nmap_requested.emit(" ".join(ips), "service", ",".join(map(str, ports)), True)

    def _selected_portinfo(self) -> list[PortInfo]:
        pairs = [self._key_for_row(r) for r in self.table.selected_row_indices()]
        return [self.results[k] for k in pairs if k in self.results] or list(self.results.values())

    def _export(self, fmt: str) -> None:
        plist = self._selected_portinfo()
        if not plist:
            QMessageBox.information(self, "暂无结果", "请先执行端口扫描。")
            return
        path = choose_save_path(self, f"portscan_{time.strftime('%Y%m%d_%H%M%S')}.{fmt}", f"{fmt.upper()} (*.{fmt})")
        if path:
            items = list(plist)  # 不可变快照，后台导出期间扫描继续写入不影响本次导出
            target_label = " / ".join(sorted({p for p in self.target_edit.text().split() if p})[:3]) or "target"
            self.run_export_async(
                lambda: export_ports(target_label, items, path, fmt),
                label="导出端口扫描结果",
                on_success=lambda out: self.ctx.log_message.emit(f"已导出 {len(items)} 个端口记录到：{out}"),
            )
