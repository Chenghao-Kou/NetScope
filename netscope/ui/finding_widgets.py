"""多页面复用的风险浏览控件（FindingBrowserWidget）。

被“多工具漏洞扫描”、“设备分析台”、“情报汇总中心”三个页面共享，统一提供：
按等级/状态/交叉确认/关键字过滤、按风险 UID 保持选中行、各工具证据链详情视图、
状态流转（待处理/忽略/已修复）、MITRE 官方 CVE 在线查询（含 CISA KEV 提示）与 HTML/CSV/JSON 导出。
"""

from __future__ import annotations

import time

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..intel_reports import export_findings
from ..models import SEVERITY_CN
from ..vuln_scan import query_mitre_cve
from .widgets import Card, DataTable, make_button, make_check, choose_save_path

SEV_BG = {
    "critical": ("#fca5a5", "#3c1721"),
    "high": ("#fdba74", "#392416"),
    "medium": ("#fde047", "#352e14"),
    "low": ("#93c5fd", "#152b40"),
    "info": ("#cbd5e1", "#1b283b"),
}


class FindingBrowserWidget(QWidget):
    """可复用的漏洞风险浏览组件：表格 + 证据链详情 + 状态流转 + MITRE 官方查询 + 筛选导出。"""

    def __init__(self, ctx, fixed_host: str = "", parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self.fixed_host = fixed_host
        self._by_uid = {}
        self._filtered = []

        self.refresh_timer = QTimer(self)
        self.refresh_timer.setSingleShot(True)
        self.refresh_timer.setInterval(220)
        self.refresh_timer.timeout.connect(self.reload)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(7)

        frow = QHBoxLayout()
        self.sev_combo = QComboBox()
        for label, val in (("全部等级", ""), ("严重", "critical"), ("高危", "high"), ("中危", "medium"), ("低危", "low"), ("提示", "info")):
            self.sev_combo.addItem(label, val)
        self.status_combo = QComboBox()
        for label, val in (("仅待处理", "open"), ("全部状态", "all"), ("已忽略", "ignored"), ("已修复", "resolved")):
            self.status_combo.addItem(label, val)
        self.cross_cb = make_check("仅交叉确认", False)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("搜索标题、端口、CVE、工具或描述…")
        self.count_label = QLabel("0 项")
        self.count_label.setProperty("kind", "muted")

        for w in (self.sev_combo, self.status_combo, self.cross_cb, self.search_edit):
            frow.addWidget(w)
        frow.addWidget(self.count_label)
        frow.addStretch(1)
        lay.addLayout(frow)
        self.sev_combo.currentIndexChanged.connect(self.reload)
        self.status_combo.currentIndexChanged.connect(self.reload)
        self.cross_cb.toggled.connect(self.reload)
        self.search_edit.textChanged.connect(self.reload)

        self.table = DataTable(["等级", "主机", "端口", "漏洞标题 / CVE", "来源工具 / 置信", "CVSS", "状态"], multi=False, stretch_last=False)
        self.table.set_default_widths([78, 108, 56, 275, 175, 58, 80])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.itemSelectionChanged.connect(self._update_detail)
        self.table.doubleClicked.connect(lambda _i: self._jump_device())
        self.table.add_extra_action("在设备分析台中打开该主机", lambda rows: self._jump_device(rows))
        self.table.add_extra_action("查询 MITRE 官方 CVE 详情", lambda _rows: self.query_cve())
        self.table.add_extra_action("从台账移除选中风险记录", self._remove_selected)
        lay.addWidget(self.table, 3)

        detail_card = Card()
        dhead = QHBoxLayout()
        self.detail_title = QLabel("选中一条风险查看详情")
        self.detail_title.setProperty("kind", "cardTitle")
        dhead.addWidget(self.detail_title, 1)
        for label, st, kind in (("待处理", "open", ""), ("忽略", "ignored", ""), ("已修复", "resolved", "")):
            b = make_button(label, kind, on_click=lambda _c=False, _s=st: self.set_status(_s))
            b.setStyleSheet("padding: 4px 9px;")
            b.setToolTip({"open": "重新标记为待处理风险", "ignored": "标记为已知风险/忽略（重扫后仍保持忽略）", "resolved": "标记已修复（若复查再次出现会自动重开提醒）"}[st])
            dhead.addWidget(b)
        self.cve_btn = make_button("查询 MITRE 官方 CVE", icon_name="globe", on_click=self.query_cve)
        dhead.addWidget(self.cve_btn)
        dhead.addWidget(make_button("去设备分析台", on_click=self._jump_device))
        detail_card.body.addLayout(dhead)

        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setProperty("mono", True)
        self.view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.view.setMaximumHeight(210)
        detail_card.body.addWidget(self.view)
        lay.addWidget(detail_card, 2)

        exp_row = QHBoxLayout()
        exp_row.addStretch(1)
        exp_row.addWidget(make_button("导出当前筛选 (CSV/JSON/HTML)", icon_name="export", on_click=self.export_filtered))
        lay.addLayout(exp_row)

        self.ctx.intel_changed.connect(self.refresh_timer.start)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.reload()

    def set_fixed_host(self, ip: str) -> None:
        self.fixed_host = ip
        self.reload()

    def _selected_uid(self) -> str:
        rows = self.table.selected_row_indices()
        if rows:
            it = self.table.item(rows[0], 0)
            if it:
                return str(it.data(Qt.ItemDataRole.UserRole) or "")
        return ""

    def selected_finding(self):
        uid = self._selected_uid()
        return self._by_uid.get(uid)

    def reload(self) -> None:
        keep_uid = self._selected_uid()
        flist = self.ctx.intel.list_findings(
            severity=self.sev_combo.currentData() or "",
            status=self.status_combo.currentData() or "open",
            query=self.search_edit.text(),
            host=self.fixed_host,
            cross_only=self.cross_cb.isChecked(),
        )
        self._filtered = flist
        self._by_uid = {f.uid: f for f in flist}
        self.count_label.setText(f"显示 {len(flist)} 项")

        rows = []
        for f in flist:
            tools_str = " + ".join(f.tools)
            conf = "交叉确认" if f.cross_validated else f.confidence
            st_cn = {"open": "待处理", "ignored": "已忽略", "resolved": "已修复"}.get(f.status, f.status)
            cve_prev = f" [{', '.join(f.cve_ids[:2])}]" if f.cve_ids else ""
            rows.append(
                [
                    (SEVERITY_CN.get(f.severity, f.severity), f.uid),
                    f.host,
                    f.port or "—",
                    f.title[:70] + cve_prev,
                    f"{tools_str[:36]} · {conf}",
                    f.cvss if f.cvss is not None else "—",
                    st_cn,
                ]
            )
        self.table.set_rows(rows, preserve_selection_col=0)
        uid_to_row = {}
        for r in range(self.table.rowCount()):
            it = self.table.item(r, 0)
            uid = str(it.data(Qt.ItemDataRole.UserRole)) if it else ""
            uid_to_row[uid] = r
            f = self._by_uid.get(uid)
            if f:
                fg, bg = SEV_BG.get(f.severity, ("#cbd5e1", "#1b283b"))
                it.setForeground(QColor(fg))
                it.setBackground(QColor(bg))

        if keep_uid and keep_uid in uid_to_row:
            self.table.selectRow(uid_to_row[keep_uid])
        elif flist and self.table.rowCount() > 0 and not self.table.selected_row_indices():
            self.table.selectRow(0)
        self._update_detail()

    def _update_detail(self) -> None:
        f = self.selected_finding()
        if not f:
            self.detail_title.setText("无匹配风险记录（可切换上方状态下拉框查看已忽略/已修复项）")
            self.view.setPlainText("")
            self.cve_btn.setEnabled(False)
            return
        self.detail_title.setText(f"[{SEVERITY_CN.get(f.severity, f.severity)}] {f.title}")
        self.cve_btn.setEnabled(bool(f.cve_ids))
        from ..i18n import tr as _tr

        sev_cn = _tr(SEVERITY_CN.get(f.severity, f.severity))
        st_cn = _tr({"open": "待处理", "ignored": "已忽略（已知风险）", "resolved": "已标记修复"}.get(f.status, f.status))
        cross_txt = _tr(f"是（{len(f.tools)} 个工具交叉命中）") if f.cross_validated else _tr("否（单工具报告）")
        lines = [
            f"风险 UID: {f.uid}    等级: {sev_cn}    CVSS: {f.cvss if f.cvss is not None else '—'}",
            f"位置: {f.host}:{f.port or '—'}/{f.protocol}    规则/模板: {f.rule_id}",
            f"来源工具: {' + '.join(f.tools)}    交叉验证: {cross_txt}",
            f"置信度: {f.confidence}    状态: {st_cn}    CVE: {', '.join(f.cve_ids) or '无/未标注'}",
            f"首次发现: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(f.first_seen))}    最近确认: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(f.last_seen))}",
            "",
            "【漏洞描述】",
            f.description or "（来源工具未提供描述）",
            "",
            "【修复与加固建议】",
            f.remediation or "（暂无修复建议，请查阅相关厂商安全公告）",
            "",
            "【各工具独立证据链】",
        ]
        for tool, ev in f.tool_evidence.items():
            lines.append(f"── 来自 [{tool}] " + "─" * 38)
            lines.append(ev or "（无原始输出片段）")
            lines.append("")
        if f.references:
            lines.append("【参考链接】")
            lines.extend(f.references[:12])
        self.view.setPlainText("\n".join(lines))

    def _after_intel_write(self, _result=None) -> None:
        """后台状态变更/移除并落盘完成后，在主线程刷新表格（由 submit_intel_task 回调排队执行）。"""

        self.ctx.schedule_intel_signal()
        self.reload()

    def set_status(self, status: str) -> None:
        f = self.selected_finding()
        if not f:
            return
        uid = f.uid
        # 状态变更会同步落盘 JSON，放到后台串行队列执行，完成后回调刷新表格
        self.ctx.submit_intel_task(lambda: self.ctx.intel.set_finding_status(uid, status), on_done=self._after_intel_write)

    def _remove_selected(self, rows: list[int]) -> None:
        uids = []
        for r in rows:
            it = self.table.item(r, 0)
            if it:
                uids.append(str(it.data(Qt.ItemDataRole.UserRole)))
        if uids and self.ctx.confirm_risk(self, "移除风险记录", [f"将从情报台账中移除选中的 {len(uids)} 条记录（不影响资产和快照）。若再次扫描到它们，它们会作为新发现重新出现。"], "确认移除"):
            self.ctx.submit_intel_task(lambda: self.ctx.intel.remove_findings(uids), on_done=self._after_intel_write)

    def _jump_device(self, rows=None) -> None:
        f = self.selected_finding()
        if f:
            self.ctx.device_requested.emit(f.host)

    def query_cve(self) -> None:
        f = self.selected_finding()
        if not f or not f.cve_ids:
            QMessageBox.information(self, "无 CVE 编号", "当前选中的风险没有关联 CVE 编号（可能属于未授权配置或基线加固项）。")
            return
        cve = f.cve_ids[0]
        self.cve_btn.setEnabled(False)
        self.cve_btn.setText("正在查询 MITRE…")

        def work(_p, _c):
            return query_mitre_cve(cve)

        def done(info: dict) -> None:
            self.cve_btn.setEnabled(True)
            self.cve_btn.setText("查询 MITRE 官方 CVE")
            refs = "\n".join(f"  • {u}" for u in info.get("references", []))
            text = (
                f"{info['cve']} 官方详情\n"
                f"数据来源：{info.get('source')}（{'本地缓存' if info.get('from_cache') else '实时获取'}）\n"
                f"发布日期：{info.get('published')}    状态：{info.get('state')}\n"
                f"CVSS 评分：{info.get('cvss') or '未给出'}\n"
                f"CVSS 向量：{info.get('vector') or '—'}\n"
                f"CISA 在野利用情报：{info.get('kev_note') or '未在 ADP 中标记为活跃利用/KEV'}\n\n"
                f"【官方英文描述原文】\n{info.get('description')}\n\n"
                f"【官方参考链接】\n{refs or '  （无）'}"
            )
            self._show_text_dialog(f"{cve} - MITRE 官方详情", text)

        def err(msg: str) -> None:
            self.cve_btn.setEnabled(True)
            self.cve_btn.setText("查询 MITRE 官方 CVE")
            QMessageBox.warning(self, "CVE 查询失败", f"查询 {cve} 失败（检查网络/代理连接）：\n{msg}")

        self.ctx.start_function_worker(work, self, on_result=done, on_error=err)

    def _show_text_dialog(self, title: str, text: str) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle(title)
        dlg.resize(820, 580)
        lay = QVBoxLayout(dlg)
        view = QPlainTextEdit()
        view.setReadOnly(True)
        view.setProperty("mono", True)
        view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        view.setPlainText(text)
        lay.addWidget(view, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        cp = QPushButton("复制全文")
        from PySide6.QtWidgets import QApplication

        cp.clicked.connect(lambda: QApplication.clipboard().setText(text))
        close = QPushButton("关闭")
        close.clicked.connect(dlg.accept)
        row.addWidget(cp)
        row.addWidget(close)
        lay.addLayout(row)
        dlg.exec()

    def export_filtered(self) -> None:
        if not self._filtered:
            QMessageBox.information(self, "无数据", "当前筛选结果为空。")
            return
        path = choose_save_path(
            self,
            f"vuln_findings_{time.strftime('%Y%m%d_%H%M%S')}.html",
            "HTML 交互报告 (*.html);;CSV 表格 (*.csv);;JSON (*.json)",
        )
        if not path:
            return
        low = path.lower()
        fmt = "html" if low.endswith(".html") else ("json" if low.endswith(".json") else "csv")
        items = list(self._filtered)  # 不可变快照，后台生成报告期间筛选结果变化也不影响

        # 风险台账全量导出（HTML 含内联交互 JS/CSS）可能较大：放到后台线程生成并写盘
        def work(_p, _c):
            return export_findings(items, path, fmt)

        def done(out) -> None:
            self.ctx.log_message.emit(f"已导出 {len(items)} 条风险到：{out}")

        def err(msg: str) -> None:
            QMessageBox.warning(self, "导出失败", msg)

        self.ctx.start_function_worker(work, self, on_result=done, on_error=err)
