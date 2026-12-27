from __future__ import annotations

import os
import subprocess
import webbrowser
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ...config import APP_DATA_DIR, EXPORT_DIR, HISTORY_DIR, ensure_dirs
from ...i18n import LANGUAGE_NAMES, SUPPORTED_LANGUAGES, get_language
from ... import tools_manager
from ...utils import (
    CREATE_NO_WINDOW,
    find_nmap,
    is_admin,
    open_path_in_explorer,
    run_capture,
)
from ..base_page import BasePage
from ..widgets import Card, DataTable, Pill, make_button, relaunch_admin_flow


class SettingsPage(BasePage):
    page_title = "设置与诊断"
    page_subtitle = "Nmap / Npcap 环境配置、权限提升、OUI 厂商库更新、默认参数与许可证说明"

    def __init__(self, ctx, parent=None) -> None:
        super().__init__(ctx, parent)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        lay = QVBoxLayout(body)
        lay.setSpacing(11)
        scroll.setWidget(body)
        self.root.addWidget(scroll, 1)

        # ---- 环境状态 ----
        env_card = Card("运行环境、Nmap 与 Npcap 驱动")
        status_row = QHBoxLayout()
        self.pill_priv = Pill("权限检测中", "info")
        self.pill_nmap = Pill("Nmap 检测中", "muted")
        self.pill_npcap = Pill("Npcap 检测中", "muted")
        status_row.addWidget(self.pill_priv)
        status_row.addWidget(self.pill_nmap)
        status_row.addWidget(self.pill_npcap)
        status_row.addStretch(1)
        status_row.addWidget(make_button("重新检测环境", icon_name="refresh", on_click=self._force_refresh_environment))
        env_card.body.addLayout(status_row)

        np_form = QFormLayout()
        nmap_path_row = QHBoxLayout()
        self.nmap_path_edit = QLineEdit(ctx.settings.get("nmap_path", ""))
        self.nmap_path_edit.setPlaceholderText("留空则自动查找：随包 nmap/nmap.exe → PATH → Program Files")
        nmap_path_row.addWidget(self.nmap_path_edit, 1)
        nmap_path_row.addWidget(make_button("浏览 nmap.exe", on_click=self._browse_nmap))
        nmap_path_row.addWidget(make_button("保存路径", "", on_click=self._save_nmap_path))
        np_form.addRow("Nmap 路径配置：", self._row_widget(nmap_path_row))
        self.lbl_nmap_effective = QLabel("")
        self.lbl_nmap_effective.setProperty("kind", "mono")
        self.lbl_nmap_effective.setWordWrap(True)
        np_form.addRow("当前生效路径：", self.lbl_nmap_effective)
        self.lbl_npcap_detail = QLabel("")
        self.lbl_npcap_detail.setWordWrap(True)
        np_form.addRow("Npcap 详情：", self.lbl_npcap_detail)
        env_card.body.addLayout(np_form)

        env_btns = QHBoxLayout()
        self.admin_btn = make_button("以管理员身份重启本工具", "", "admin", lambda: relaunch_admin_flow(self))
        env_btns.addWidget(self.admin_btn)
        # Npcap 免费许可证不允许随软件再分发：不随包安装器，仅提供官方下载页入口
        env_btns.addWidget(make_button("打开 Npcap 官方下载页", icon_name="download", on_click=self.install_npcap))
        env_btns.addStretch(1)
        env_card.body.addLayout(env_btns)
        self.npcap_hint_label = QLabel("")
        self.npcap_hint_label.setProperty("kind", "muted")
        self.npcap_hint_label.setWordWrap(True)
        env_card.body.addWidget(self.npcap_hint_label)
        lay.addWidget(env_card)

        # ---- 第三方工具检测与独立更新（v1.3.1） ----
        tools_card = Card("第三方工具检测与独立更新", "Nmap / Nuclei / fscan 为独立第三方工具（非本项目作者编写），仅以外部程序方式调用；请遵守各自许可条款")
        self.tools_table = DataTable(["工具", "来源", "当前版本", "官方最新", "可执行文件路径"], multi=True, stretch_last=True)
        self.tools_table.setMaximumHeight(200)
        # 来源列英文“Updated (user)”较长，留足 132px 避免省略号截断
        self.tools_table.set_default_widths([84, 132, 92, 88, 480])
        tools_card.body.addWidget(self.tools_table)
        self.lbl_tools_summary = QLabel("尚未检测。点击“重新检测工具”自动查找本机已安装的 Nmap / Nuclei / fscan。")
        self.lbl_tools_summary.setWordWrap(True)
        self.lbl_tools_summary.setProperty("kind", "muted")
        tools_card.body.addWidget(self.lbl_tools_summary)
        self.tools_progress = QProgressBar()
        self.tools_progress.setValue(0)
        tools_card.body.addWidget(self.tools_progress)
        tools_btns = QHBoxLayout()
        tools_btns.addWidget(make_button("重新检测工具", icon_name="refresh", on_click=self.refresh_tools_async))
        tools_btns.addWidget(make_button("检查官方更新", icon_name="refresh", on_click=self.check_tool_updates_async))
        tools_btns.addWidget(make_button("更新所选工具", icon_name="download", on_click=self.update_selected_tool_async))
        tools_btns.addWidget(make_button("打开官方 Nmap 下载页", icon_name="download", on_click=lambda: webbrowser.open("https://nmap.org/download.html")))
        tools_btns.addStretch(1)
        tools_card.body.addLayout(tools_btns)
        self.lbl_tools_notice = QLabel("")
        self.lbl_tools_notice.setWordWrap(True)
        self.lbl_tools_notice.setProperty("kind", "muted")
        tools_card.body.addWidget(self.lbl_tools_notice)
        self._tool_statuses: list[tools_manager.ToolStatus] = []
        lay.addWidget(tools_card)

        # ---- CLI 可用性 ----
        cli_card = Card("内置命令行工具可用性检测")
        self.cli_table = DataTable(["工具/组件", "状态", "解析到的路径"], multi=False, stretch_last=True)
        self.cli_table.setMaximumHeight(260)
        self.cli_table.set_default_widths([150, 100, 560])
        cli_card.body.addWidget(self.cli_table)
        lay.addWidget(cli_card)

        # ---- 界面语言（zh-CN / en-US）：切换立即生效并写入 settings.json ----
        lang_card = Card("界面语言 / Language", "切换立即生效；当前窗口内容会按所选语言重新生成")
        lang_row = QHBoxLayout()
        lang_lbl = QLabel("界面语言：")
        lang_lbl.setProperty("kind", "muted")
        lang_row.addWidget(lang_lbl)
        self.lang_combo = QComboBox()
        for _code in SUPPORTED_LANGUAGES:
            self.lang_combo.addItem(LANGUAGE_NAMES[_code], _code)
        _cur = next((i for i in range(self.lang_combo.count()) if self.lang_combo.itemData(i) == get_language()), 0)
        self.lang_combo.setCurrentIndex(_cur)
        self.lang_combo.currentIndexChanged.connect(self._on_language_selected)
        lang_row.addWidget(self.lang_combo, 1)
        lang_card.body.addLayout(lang_row)
        lay.addWidget(lang_card)

        # ---- 默认扫描参数 ----
        pref_card = Card("默认扫描与刷新参数")
        pf = QFormLayout()
        self.sp_refresh = self._spin(1000, 30000, int(ctx.settings.get("refresh_interval_ms", 3000)), " ms")
        self.sp_concurrency = self._spin(10, 1000, int(ctx.settings.get("port_concurrency", 200)), "")
        self.sp_ptimeout = self._spin(100, 5000, int(ctx.settings.get("port_timeout_ms", 650)), " ms")
        self.sp_ping_timeout = self._spin(200, 5000, int(ctx.settings.get("host_ping_timeout_ms", 700)), " ms")
        self.sp_max_targets = self._spin(256, 65536, int(ctx.settings.get("max_targets", 4096)), " 个")
        pf.addRow("仪表盘连接自动刷新间隔：", self.sp_refresh)
        pf.addRow("端口扫描默认全局并发：", self.sp_concurrency)
        pf.addRow("端口连接默认超时：", self.sp_ptimeout)
        pf.addRow("主机 Ping 默认超时：", self.sp_ping_timeout)
        pf.addRow("单次内网扫描目标数量安全上限：", self.sp_max_targets)
        pref_card.body.addLayout(pf)
        pref_card.body.addWidget(make_button("保存默认参数", "", on_click=self.save_preferences))
        lay.addWidget(pref_card)

        # ---- OUI 厂商库 ----
        oui_card = Card("MAC 地址厂商库（OUI）", "默认离线使用 Nmap 自带 nmap-mac-prefixes（源自 IEEE），可选在线合并 IEEE 官方最新 CSV")
        self.lbl_oui = QLabel("")
        self.lbl_oui.setWordWrap(True)
        self.oui_bar = QProgressBar()
        self.oui_bar.setValue(0)
        oui_row = QHBoxLayout()
        oui_row.addWidget(make_button("从 IEEE 官方更新 OUI 数据库", icon_name="download", on_click=self.update_oui))
        oui_row.addWidget(make_button("重新加载本地库", on_click=self._reload_oui_async))
        oui_row.addStretch(1)
        oui_card.body.addWidget(self.lbl_oui)
        oui_card.body.addWidget(self.oui_bar)
        oui_card.body.addLayout(oui_row)
        lay.addWidget(oui_card)

        # ---- 数据目录与许可 ----
        data_card = Card("数据存储与诊断日志")
        data_card.body.addWidget(self._text_label(f"配置与缓存目录：{APP_DATA_DIR}", mono=True))
        dr = QHBoxLayout()
        dr.addWidget(make_button("打开数据目录", icon_name="folder", on_click=lambda: (ensure_dirs(), open_path_in_explorer(APP_DATA_DIR))))
        dr.addWidget(make_button("打开历史扫描 XML", icon_name="folder", on_click=lambda: (ensure_dirs(), open_path_in_explorer(HISTORY_DIR))))
        dr.addWidget(make_button("打开导出目录", icon_name="folder", on_click=lambda: (ensure_dirs(), open_path_in_explorer(EXPORT_DIR))))
        dr.addWidget(make_button("查看错误日志", on_click=self.open_error_log))
        dr.addStretch(1)
        data_card.body.addLayout(dr)
        lay.addWidget(data_card)

        lic_card = Card("安全边界与开源许可说明")
        lic_text = (
            "• 本工具为网络管理与故障排查工具。主动扫描功能要求确认授权范围，并内置了目标数量上限、公网目标二次确认、"
            "激进发包速率与高风险 NSE 类别确认、修改路由/DHCP/ARP 命令强确认。\n"
            "• 重要声明：Nmap、Nuclei、fscan、Npcap 等均为独立第三方工具，不是 NetScope 作者编写的软件。NetScope 仅以外部进程方式调用并解析其输出，"
            "不修改其二进制与源代码；使用时必须遵守各工具自身的许可条款（Nmap：NPSL；Nuclei/fscan：MIT；Npcap：Npcap License），相关商标归各自所有者。\n"
            "• Nmap 版权归 Nmap Software LLC 所有，遵循 Nmap Public Source License (NPSL)；随包附带原始 LICENSE。NPSL 禁止将 Nmap 用于闭源商业产品，商业集成需向 Nmap Project 申请 OEM 许可。\n"
            "• Npcap 免费许可证不允许随其他软件再分发：本软件不打包、不再分发 Npcap 安装器，请自行从 https://npcap.com/#download 下载安装；未安装时基础功能仍可用。\n"
            "• 随包/可更新开源扫描器：Nuclei（ProjectDiscovery，MIT）、fscan（shadow1ng，MIT）；OpenVAS/GVM 远程连接使用 Greenbone 官方 python-gvm 库（GPL-3.0）。\n"
            "• 界面基于 PySide6 / Qt（LGPL-3.0 / GPL），系统信息采集使用 psutil（BSD），可选 ARP 补测使用 Scapy（GPL-2.0）。\n"
            "• 软件按“现状”提供，不承担因使用本工具或第三方工具造成的任何直接或间接损失；请仅在获得授权的网络范围内使用。"
        )
        lay.addWidget(self._make_multiline_card(lic_card, lic_text))
        lay.addStretch(1)

        # 后台 Nmap/Npcap 探测完成时通过信号触发本函数用缓存刷新（非 force，不会再次触发子进程，无循环风险）
        self.ctx.env_probe_changed.connect(self.refresh_environment)
        self.refresh_environment()
        # 页面初始化时立即触发一次后台探测（nmap --version / sc.exe query npcap），结果到达后经 env_probe_changed 刷新界面
        self._force_refresh_environment()
        # 页面构造后在后台检测本机第三方工具（Nmap / Nuclei / fscan），不阻塞 UI 线程
        self.refresh_tools_async()

    def _on_language_selected(self, index: int) -> None:
        """语言下拉框变化：写入 ctx 并即时切换（ctx.language_changed → 主窗口重建当前界面）。"""

        code = self.lang_combo.itemData(index)
        if not code or code == self.ctx.language:
            return
        self.ctx.set_language(str(code))

    def _force_refresh_environment(self) -> None:
        """用户手动点击“重新检测环境”：强制后台重新查询 nmap 版本/Npcap/CLI 可用性/OUI 统计，结果到达自动刷新。"""

        nmap = find_nmap(self.nmap_path_edit.text().strip())
        if nmap:
            self.ctx.get_nmap_version_text(nmap, force=True)
        self.ctx.get_npcap_info_cached(force=True)
        self.ctx.get_cli_availability_cached(nmap, force=True)
        self.ctx.get_oui_info_cached(force=True)
        self.refresh_environment()

    @staticmethod
    def _row_widget(layout: QHBoxLayout) -> QWidget:
        w = QWidget()
        w.setLayout(layout)
        layout.setContentsMargins(0, 0, 0, 0)
        return w

    @staticmethod
    def _spin(lo: int, hi: int, val: int, suffix: str) -> QSpinBox:
        s = QSpinBox()
        s.setRange(lo, hi)
        s.setValue(val)
        s.setSuffix(suffix)
        return s

    @staticmethod
    def _text_label(text: str, mono: bool = False) -> QLabel:
        lbl = QLabel(text)
        lbl.setWordWrap(True)
        lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        if mono:
            lbl.setProperty("kind", "mono")
        return lbl

    @staticmethod
    def _make_multiline_card(card: Card, text: str) -> Card:
        lbl = QLabel(text)
        lbl.setWordWrap(True)
        lbl.setStyleSheet("color: #b9cbe4; line-height: 1.6;")
        card.body.addWidget(lbl)
        return card

    # ---- 环境检测 ----
    def refresh_environment(self) -> None:
        adm = is_admin()
        self.pill_priv.set_tone("ok" if adm else "warn", "管理员权限" if adm else "标准用户权限")
        self.admin_btn.setEnabled(not adm)
        self.admin_btn.setText("当前已是管理员" if adm else "以管理员身份重启本工具")

        nmap = find_nmap(self.nmap_path_edit.text().strip())
        self.lbl_nmap_effective.setText(nmap or "未找到 Nmap！可点击“浏览 nmap.exe”指定路径，或检查随包 nmap 目录。")
        # nmap --version 与 sc.exe query npcap 均走 AppContext 的后台缓存探测，本函数（主线程槽函数）绝不直接 run_capture
        ver_cached = self.ctx.get_nmap_version_text(nmap) if nmap else ""
        if nmap:
            if ver_cached:
                self.pill_nmap.set_tone("ok", f"Nmap {ver_cached}")
            else:
                self.pill_nmap.set_tone("warn", "Nmap 版本后台读取中…")
        else:
            self.pill_nmap.set_tone("danger", "未找到 Nmap")

        npc = self.ctx.get_npcap_info_cached()
        self._npc_info_cache = npc
        if not npc:
            # 仅更新 Npcap 局部标签为“检测中”，继续向下执行安装器与 CLI 可用性表初始化（不可提前 return）
            self.pill_npcap.set_tone("warn", "Npcap 后台检测中…")
            self.lbl_npcap_detail.setText("正在后台线程查询 Npcap 驱动与服务状态，请稍候…")
        else:
            if npc.get("running"):
                note = "运行正常（允许非管理员抓包/ARP）" if npc.get("admin_only") == 0 else ("限制仅管理员抓包" if npc.get("admin_only") == 1 else "")
                self.pill_npcap.set_tone("ok" if npc.get("admin_only") != 1 else "warn", f"Npcap {npc.get('version') or ''} 运行中".strip())
            else:
                note = "Npcap 驱动未运行或未安装，原始包扫描不可用（Connect 扫描仍可用）"
                self.pill_npcap.set_tone("warn", "Npcap 未运行")
            self.lbl_npcap_detail.setText(
                f"驱动服务：{'运行中' if npc['running'] else '未运行'} | AdminOnly={npc.get('admin_only')} | 版本={npc.get('version') or '未知'}\n"
                f"说明：{note}\nwpcap.dll：{npc.get('dll_path') or '未找到'}"
            )

        # Npcap 免费许可证不允许随软件再分发：本程序不附带安装器，仅引导至官方下载页
        self.npcap_hint_label.setText(
            "Npcap 是第三方 Windows 抓包驱动（Nmap Project），其免费许可证不允许随本软件再分发，请点击上方按钮到官网 https://npcap.com/#download 自行下载安装。"
            "安装时请按向导默认选项（勾选“Install Npcap in WinPcap API-compatible Mode”可选），完成后回到本页点击“重新检测环境”。"
            "未安装 Npcap 时 Connect 方式扫描与本机连接查看仍可用，仅 ARP/SYN/OS 识别等功能受限。"
        )

        # CLI 可用性（多次 shutil.which 遍历 PATH，实测 300ms+）：主线程只读缓存，未就绪时后台刷新并提示
        avail = self.ctx.get_cli_availability_cached(nmap)
        if avail:
            rows = [[name, ("可用" if path else "未找到"), path or "—"] for name, path in avail.items()]
        else:
            rows = [["（正在后台检测命令行工具可用性…）", "检测中", "—"]]
        self.cli_table.set_rows(rows, preserve_selection_col=None)
        self.reload_oui()

    def _browse_nmap(self) -> None:
        from PySide6.QtWidgets import QFileDialog

        path, _ = QFileDialog.getOpenFileName(self, "选择 nmap.exe", self.nmap_path_edit.text() or r"C:\Program Files (x86)\Nmap", "Nmap 可执行文件 (nmap.exe);;所有文件 (*.*)")
        if path:
            self.nmap_path_edit.setText(path)
            self._save_nmap_path()

    def _save_nmap_path(self) -> None:
        custom = self.nmap_path_edit.text().strip()
        if custom and not Path(custom).is_file():
            QMessageBox.warning(self, "路径无效", f"文件不存在：{custom}")
            return
        self.ctx.settings["nmap_path"] = custom
        self.ctx.save_settings()
        self.ctx.log_message.emit("Nmap 路径配置已保存。")
        self.refresh_environment()

    def save_preferences(self) -> None:
        s = self.ctx.settings
        s["refresh_interval_ms"] = self.sp_refresh.value()
        s["port_concurrency"] = self.sp_concurrency.value()
        s["port_timeout_ms"] = self.sp_ptimeout.value()
        s["host_ping_timeout_ms"] = self.sp_ping_timeout.value()
        s["max_targets"] = self.sp_max_targets.value()
        self.ctx.save_settings()
        self.ctx.log_message.emit("默认参数已保存并立即生效。")
        QMessageBox.information(self, "已保存", "默认扫描与刷新参数已保存。")

    def install_npcap(self) -> None:
        """打开 Npcap 官方下载页（本软件不再随包分发 Npcap 安装器，遵守其免费许可证）。"""

        webbrowser.open("https://npcap.com/#download")
        self.ctx.log_message.emit("已打开 Npcap 官方下载页（Npcap 免费许可证不允许随软件再分发，请从官网下载安装）。")

    # ---- 第三方工具检测与独立更新（v1.3.1） ----
    def _render_tools_table(self, statuses: list[tools_manager.ToolStatus]) -> None:
        self._tool_statuses = list(statuses)
        lang = get_language()
        rows = []
        for r in tools_manager.tools_summary(statuses, lang):
            rows.append([r["name"], r["source"], r["version"], r["latest"], r["path"]])
        self.tools_table.set_rows(rows, preserve_selection_col=0)
        found_n = sum(1 for s in statuses if s.found)
        upd_n = sum(1 for s in statuses if s.update_available)
        if lang and str(lang).startswith("en"):
            self.lbl_tools_summary.setText(f"Detected {found_n}/{len(statuses)} third-party tools; {upd_n} update(s) available. Select a Nuclei/fscan row and click Update to install the official release.")
            self.lbl_tools_notice.setText("Nmap / Nuclei / fscan / Npcap are independent third-party tools, NOT written by the NetScope author. NetScope invokes them as external programs and complies with their licenses (Nmap: NPSL; Nuclei & fscan: MIT; Npcap: not redistributed).")
        else:
            self.lbl_tools_summary.setText(f"已检测到 {found_n}/{len(statuses)} 个第三方工具，发现 {upd_n} 项可更新。选中 Nuclei/fscan 行后点击“更新所选工具”即可从官方 Release 下载安装。")
            self.lbl_tools_notice.setText("声明：Nmap / Nuclei / fscan / Npcap 均为独立第三方工具，不是本软件作者编写的；本软件仅以外部进程调用，并遵守各自许可条款（Nmap：NPSL；Nuclei 与 fscan：MIT；Npcap 不随包再分发）。")

    def refresh_tools_async(self) -> None:
        """后台检测本机 Nmap / Nuclei / fscan 的安装位置与版本（不阻塞主线程）。"""

        self.lbl_tools_summary.setText("正在后台检测本机第三方工具（Nmap / Nuclei / fscan）…")
        self.tools_progress.setValue(5)

        def work(_prog, _cancel):
            return tools_manager.detect_tools()

        def done(statuses: list[tools_manager.ToolStatus]) -> None:
            self.tools_progress.setValue(100)
            # 保留已有的“最新版本/可更新”信息（如已查过）
            old = {s.key: s for s in self._tool_statuses}
            for s in statuses:
                if s.key in old and old[s.key].latest_version:
                    s.latest_version = old[s.key].latest_version
                    if s.version and s.latest_version:
                        s.update_available = tools_manager.is_newer(s.latest_version, s.version)
            self._render_tools_table(statuses)

        self.run_task(work, on_result=done, on_error=lambda m: self.lbl_tools_summary.setText(f"工具检测失败：{m}"))

    def check_tool_updates_async(self) -> None:
        """后台查询官方最新版本并与本地版本比较。"""

        statuses = list(self._tool_statuses)
        if not statuses:
            self.refresh_tools_async()
            return

        def work(prog, _cancel):
            return tools_manager.check_updates(statuses, progress_cb=prog)

        def done(updated: list[tools_manager.ToolStatus]) -> None:
            self.tools_progress.setValue(100)
            self._render_tools_table(updated)

        self.run_task(work, on_result=done, on_progress=lambda p, m: (self.tools_progress.setValue(p), self.lbl_tools_summary.setText(m)), on_error=lambda m: self.lbl_tools_summary.setText(f"检查更新失败：{m}"))

    def _selected_tool_key(self) -> str:
        rows = self.tools_table.selected_row_indices()
        if rows:
            idx = rows[0]
            if 0 <= idx < len(self._tool_statuses):
                return self._tool_statuses[idx].key
        return ""

    def update_selected_tool_async(self) -> None:
        """从官方 GitHub Release 下载并校验后更新所选工具（Nuclei / fscan）。Nmap 走官方下载页。"""

        key = self._selected_tool_key()
        if not key:
            QMessageBox.information(self, "请先选择工具", "请在上方工具表格中选中一行（Nuclei 或 fscan），再点击“更新所选工具”。")
            return
        if key == "nmap":
            QMessageBox.information(
                self,
                "Nmap 更新说明",
                "Nmap 官方 Windows 版只提供安装程序（setup.exe），不提供可静默替换的压缩包，且 Npcap 不可再分发。\n"
                "将打开 Nmap 官方下载页，请下载并安装新版后，回到本页点击“重新检测工具”。",
            )
            webbrowser.open("https://nmap.org/download.html")
            return

        def work(prog, cancel):
            return tools_manager.update_tool(key, progress_cb=prog, cancel_event=cancel)

        def done(res: dict) -> None:
            if res.get("ok"):
                QMessageBox.information(self, "更新完成", res.get("message", "更新完成"))
                self.ctx.log_message.emit(res.get("message", "已更新第三方工具"))
                self._force_refresh_environment()
                self.refresh_tools_async()
            else:
                QMessageBox.warning(self, "未执行更新", res.get("message", "不支持更新该工具"))

        self.run_task(
            work,
            on_result=done,
            on_progress=lambda p, m: (self.tools_progress.setValue(min(99, max(0, p))), self.lbl_tools_summary.setText(m)),
            on_error=lambda m: QMessageBox.warning(self, "工具更新失败", m),
        )

    def reload_oui(self) -> None:
        # OUI 统计可能解析数 MB IEEE CSV，改为读后台缓存；缓存未就绪时先显示“后台加载中”，完成后 env_probe_changed 自动补刷
        info = self.ctx.get_oui_info_cached()
        if info is None:
            self.lbl_oui.setText("OUI 前缀库：正在后台加载…")
            return
        count, has_ieee = info
        self.lbl_oui.setText(f"当前已加载 {count:,} 个 MAC 前缀（前 24 位 OUI）。IEEE CSV 缓存：{'已合并（缓存存在）' if has_ieee else '未下载（使用 Nmap 本地前缀库）'}。")

    def _reload_oui_async(self) -> None:
        """手动“重新加载本地库”：后台重新解析 OUI 文件并刷新统计，避免在主线程读盘几 MB。"""

        self.lbl_oui.setText("OUI 前缀库：正在后台重新加载…")

        def work() -> tuple[int, bool]:
            self.ctx.oui.reload()
            return self.ctx.oui.source_info()

        self.ctx.submit_bg_task(work, on_done=self._on_oui_reloaded)

    def _on_oui_reloaded(self, res) -> None:
        # 后台 reload 已完成，直接同步更新界面缓存并刷新标签（主线程安全）
        if res:
            self.ctx._oui_info_cache = (int(res[0]), bool(res[1]))
        self.reload_oui()

    def update_oui(self) -> None:
        """从 IEEE 官方更新 OUI 数据库（后台下载），完成后刷新统计。"""
        self.oui_bar.setValue(2)

        def work(prog, _cancel):
            n = self.ctx.oui.update_from_ieee(timeout=60, progress_cb=prog)
            return n

        def done(n: int) -> None:
            self.oui_bar.setValue(100)
            self.reload_oui()
            QMessageBox.information(self, "更新完成", f"成功合并 IEEE 官方 MA-L OUI 数据（{n:,} 条）。")

        self.run_task(work, on_result=done, on_progress=lambda p, m: (self.oui_bar.setValue(p), self.lbl_oui.setText(m)), on_error=lambda m: QMessageBox.warning(self, "OUI 更新失败", m))

    def open_error_log(self) -> None:
        log_path = APP_DATA_DIR / "errors.log"
        if not log_path.exists():
            QMessageBox.information(self, "暂无错误日志", "目前没有记录到未处理的后台异常日志。")
            return
        subprocess.Popen(["notepad.exe", str(log_path)], creationflags=CREATE_NO_WINDOW)
