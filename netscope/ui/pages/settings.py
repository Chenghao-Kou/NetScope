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
from ...utils import (
    CREATE_NO_WINDOW,
    find_npcap_installer,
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
        env_btns.addWidget(make_button("安装 / 修复 Npcap 驱动", icon_name="download", on_click=self.install_npcap))
        env_btns.addWidget(make_button("验证 Npcap 安装包签名", icon_name="shield", on_click=self.verify_npcap_signature))
        env_btns.addStretch(1)
        env_card.body.addLayout(env_btns)
        self.npcap_installer_label = QLabel("")
        self.npcap_installer_label.setProperty("kind", "muted")
        self.npcap_installer_label.setWordWrap(True)
        env_card.body.addWidget(self.npcap_installer_label)
        lay.addWidget(env_card)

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
            "• Nmap 与 Npcap 版权归 Nmap Software LLC 所有，遵循 Nmap Public Source License (NPSL) 与 Npcap License。"
            "随包附带完整原始 LICENSE 文件。Npcap 内核驱动无法仅通过复制 DLL 安装，因此随包附带官方签名安装器供用户交互安装。\n"
            "• 随包开源扫描器：Nuclei（ProjectDiscovery，MIT 许可证）、fscan（shadow1ng，MIT 许可证）；OpenVAS/GVM 远程连接使用 Greenbone 官方 python-gvm 库（GPL-3.0）。\n"
            "• 界面基于 PySide6 / Qt（LGPL-3.0 / GPL），系统信息采集使用 psutil（BSD），可选 ARP 补测使用 Scapy（GPL-2.0）。\n"
            "• Nmap、Nuclei、fscan 均以独立外部子进程方式调用，未修改其二进制与源代码；相关商标归各自所有者。"
        )
        lay.addWidget(self._make_multiline_card(lic_card, lic_text))
        lay.addStretch(1)

        # 后台 Nmap/Npcap 探测完成时通过信号触发本函数用缓存刷新（非 force，不会再次触发子进程，无循环风险）
        self.ctx.env_probe_changed.connect(self.refresh_environment)
        self.refresh_environment()
        # 页面初始化时立即触发一次后台探测（nmap --version / sc.exe query npcap），结果到达后经 env_probe_changed 刷新界面
        self._force_refresh_environment()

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

        installer = find_npcap_installer()
        self.npcap_installer_label.setText(
            f"随包 Npcap 官方安装器：{installer}（{Path(installer).stat().st_size / 1024 / 1024:.2f} MB）"
            if installer
            else "未找到随包 npcap 安装器（点击安装按钮可跳转 npcap.com 官方下载页）。"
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
        installer = find_npcap_installer()
        if installer and Path(installer).is_file():
            ok = QMessageBox.question(
                self,
                "启动官方 Npcap 安装向导",
                f"即将启动随包附带的官方 Npcap 安装程序（需要管理员/UAC 确认）：\n{installer}\n\n"
                "请核对安装界面签名信息后按向导完成安装，安装完成后可点击“重新检测环境”。是否继续？",
            )
            if ok == QMessageBox.StandardButton.Yes:
                try:
                    os.startfile(installer)  # noqa: S606 - 本地已校验的官方安装器路径，交由系统 Shell 提权运行
                except OSError as exc:
                    QMessageBox.warning(self, "无法启动安装器", str(exc))
        else:
            webbrowser.open("https://npcap.com/#download")
            self.ctx.log_message.emit("已打开 Npcap 官方下载页。")

    def verify_npcap_signature(self) -> None:
        installer = find_npcap_installer()
        if not installer:
            QMessageBox.information(self, "未找到安装包", "未找到随包 npcap 安装器。")
            return

        def work(_p, _c):
            ps_cmd = f"(Get-AuthenticodeSignature -LiteralPath '{installer}').Status.ToString()"
            code, out, err = run_capture(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd], timeout=30)
            return code, out.strip(), err.strip()

        def done(res) -> None:
            _code, status, err = res
            QMessageBox.information(self, "数字签名校验结果", f"文件：{installer}\n\nAuthenticode 签名状态：{status or err}\n（预期为 Valid，签名方为 Nmap Software LLC）")

        self.run_task(work, on_result=done, on_error=lambda m: QMessageBox.warning(self, "校验异常", m))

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
