"""NetScope 主窗口：分组导航侧栏、统一顶栏、页面栈与跨页联动中枢。

布局约定（DEVELOPMENT.md 第 7.3 节）：
- 侧栏按业务域分 4 组（态势与情报 / 连接与端口 / 扫描与漏洞 / 系统工具），底部只保留版本号，不重复放环境状态卡；
- 顶栏左侧是全局唯一的页面标题与副标题（各业务页面内部不再重复绘制大标题）；
- 顶栏右侧环境状态收敛为一个可点击的状态条（点击直达设置与诊断页），与授权开关、管理员按钮并列；
- 状态栏右侧常驻情报池摘要（情报设备数 / 待处理风险数），点击直达情报汇总中心。

多语言（v1.3.0）：
- `_build_ui()` 把全部界面构建集中在一处且可重复执行；`rebuild_ui()` 先断开旧页面与 ctx 的信号连接，
  再销毁旧中央控件并重新构建，用于运行时切换语言（zh-CN / en-US）后让所有文案（含动态刷新文本）
  按新语言重新生成。窗口几何、当前页面与侧栏折叠状态在重建前后保持不变。
"""

from __future__ import annotations

from PySide6.QtCore import QRectF, QSize, Qt, QTimer
from PySide6.QtGui import QCloseEvent, QPainter
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .. import APP_TITLE, __version__
from ..i18n import tr
from ..utils import is_admin
from .icons import app_icon, icon, render_app_pixmap
from .state import AppContext
from .widgets import make_button, relaunch_admin_flow
from .pages.cli_tools import CliToolsPage
from .pages.connections import ConnectionsPage
from .pages.dashboard import DashboardPage
from .pages.hosts import HostsPage
from .pages.nmap_page import NmapPage
from .pages.portscan import PortScanPage
from .pages.settings import SettingsPage
from .pages.device_analysis import DeviceAnalysisPage
from .pages.intel_summary import IntelSummaryPage
from .pages.vuln_scan import VulnScanPage

# 全量页面元数据：(key, 短名称, 图标名, 默认副标题)。顺序同时作为 QStackedWidget 索引顺序。
NAV_ITEMS = [
    ("dashboard", "总览仪表盘", "dashboard", "网络态势焦点、实时吞吐与快速分析入口"),
    ("intel", "情报汇总中心", "layers", "自动汇聚各页扫描、本机上下文与历史报告，生成综合分析与变化追踪"),
    ("hosts", "内网主机发现", "radar", "识别网段内设备的 MAC、厂商、操作系统与开放端口"),
    ("device", "设备分析台", "monitor", "单设备 360° 画像、风险证据、快照差异与时间线"),
    ("connections", "连接与接口", "network", "TCP/UDP 连接、进程归属与网卡实时速率"),
    ("ports", "端口扫描器", "ports", "高并发端口扫描、二次复核与 Banner 识别"),
    ("vuln", "多工具漏洞扫描", "shield", "Nmap NSE、Nuclei、fscan、原生审计与 OpenVAS 联合检测"),
    ("nmap", "Nmap 工作台", "nmap", "Nmap 参数编排、NSE 脚本库与结构化报告"),
    ("cli", "命令行工具箱", "terminal", "常用网络诊断命令的图形化表单执行"),
    ("settings", "设置与诊断", "settings", "运行环境、驱动安装、默认参数与许可证"),
]

# 侧栏分组：(组标题, 组内页面 key 列表)。顺序决定侧栏展示顺序。
NAV_GROUPS = [
    ("态势与情报", ["dashboard", "intel", "hosts", "device"]),
    ("连接与端口", ["connections", "ports"]),
    ("扫描与漏洞", ["vuln", "nmap"]),
    ("系统工具", ["cli", "settings"]),
]

_NAV_META = {item[0]: item for item in NAV_ITEMS}


class LogoHeader(QWidget):
    """侧栏顶部品牌标识（自绘矢量 Logo，不依赖外部图片资源）。"""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setFixedHeight(64)
        self.collapsed = False

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        pm = render_app_pixmap(64)
        if self.collapsed:
            p.drawPixmap(QRectF(14, 10, 42, 42), pm, QRectF(0, 0, pm.width(), pm.height()))
        else:
            p.drawPixmap(QRectF(18, 11, 42, 42), pm, QRectF(0, 0, pm.width(), pm.height()))
            font = p.font()
            font.setPixelSize(19)
            font.setBold(True)
            p.setFont(font)
            p.setPen(Qt.GlobalColor.white)
            p.drawText(70, 33, "NetScope")
            font.setPixelSize(11)
            font.setBold(False)
            p.setFont(font)
            p.setPen(Qt.GlobalColor.gray)
            # 自绘文本不经过 Qt 控件翻译层，需显式调用 tr() 以支持英文界面
            p.drawText(71, 50, tr("网络分析工作台"))
        p.end()


class EnvStatusChip(QFrame):
    """顶栏环境状态摘要条：单点展示 Nmap / Npcap / 权限状态，点击跳转到设置与诊断页。"""

    def __init__(self, on_click, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("EnvStatusChip")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(34)
        self.setToolTip("运行环境状态（点击查看详情与驱动配置）")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(11, 0, 11, 0)
        lay.setSpacing(0)
        self.label = QLabel("")
        self.label.setStyleSheet("font-size: 12px;")
        lay.addWidget(self.label)
        self._on_click = on_click

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._on_click()
            event.accept()
            return
        super().mousePressEvent(event)


class MainWindow(QMainWindow):
    """应用主窗口。持有所有页面实例并负责跨页信号路由与启动自动情报收集。"""

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self.setWindowIcon(app_icon())
        self.resize(1440, 900)
        self.setMinimumSize(1160, 740)
        self.sidebar_collapsed = False
        self._auth_sync = False
        self.current_page_key = "dashboard"
        # 记录主窗口对 ctx 信号的全部连接，语言切换重建界面时逐条断开，避免旧页面被信号回调访问
        self._ctx_conns: list[tuple[object, object]] = []
        self._built = False

        self._build_ui()

        # 启动后自动后台收集本机上下文与历史扫描报告（不弹窗、不打扰当前页面）
        self._startup_worker = None
        QTimer.singleShot(1200, self._start_background_auto_collect)
        self._flush_timer = QTimer(self)
        self._flush_timer.setInterval(25000)
        # 25s 定期落盘也放到后台串行队列执行，避免每 25 秒主线程定时器在 UI 线程做 JSON 序列化与文件写入
        self._flush_timer.timeout.connect(self.ctx.flush_intel_async)
        self._flush_timer.start()
        # 运行时切换语言：重建全部界面，文案按新语言重新生成
        self.ctx.language_changed.connect(self._on_language_changed)

    # ---------------- 界面构建（可重复执行以支持语言切换） ----------------

    def _connect_ctx(self, signal, slot) -> None:
        signal.connect(slot)
        self._ctx_conns.append((signal, slot))

    def _disconnect_ctx(self) -> None:
        for signal, slot in self._ctx_conns:
            try:
                signal.disconnect(slot)
            except (RuntimeError, TypeError):
                pass
        self._ctx_conns.clear()

    def _build_ui(self) -> None:
        ctx = self.ctx
        self.setWindowTitle(f"{tr(APP_TITLE)}  v{__version__}")

        root = QWidget()
        root.setObjectName("RootContainer")
        self.setCentralWidget(root)
        root_lay = QHBoxLayout(root)
        root_lay.setContentsMargins(0, 0, 0, 0)
        root_lay.setSpacing(0)

        # ==================== 左侧：分组导航栏 ====================
        self.sidebar = QFrame()
        self.sidebar.setObjectName("Sidebar")
        self.sidebar.setFixedWidth(66 if self.sidebar_collapsed else 218)
        side_lay = QVBoxLayout(self.sidebar)
        side_lay.setContentsMargins(0, 2, 0, 8)
        side_lay.setSpacing(2)

        self.logo = LogoHeader()
        self.logo.collapsed = self.sidebar_collapsed
        side_lay.addWidget(self.logo)

        collapse_row = QHBoxLayout()
        collapse_row.setContentsMargins(14, 0, 14, 2)
        self.collapse_btn = make_button("« 收起导航", "ghost", on_click=self.toggle_sidebar)
        self.collapse_btn.setStyleSheet("font-size: 11px; padding: 3px 6px;")
        collapse_row.addWidget(self.collapse_btn)
        collapse_row.addStretch(1)
        side_lay.addLayout(collapse_row)

        # 分组导航放进滚动区，保证最小窗口高度下也能完整访问所有入口
        nav_scroll = QScrollArea()
        nav_scroll.setWidgetResizable(True)
        nav_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        nav_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        nav_container = QWidget()
        nav_lay = QVBoxLayout(nav_container)
        nav_lay.setContentsMargins(0, 0, 0, 4)
        nav_lay.setSpacing(1)

        self.nav_buttons: dict[str, QPushButton] = {}
        self.nav_labels: dict[str, str] = {}
        self.nav_group_labels: list[QLabel] = []

        for group_title, keys in NAV_GROUPS:
            glbl = QLabel(group_title)
            glbl.setProperty("kind", "navGroup")
            glbl.setVisible(not self.sidebar_collapsed)
            nav_lay.addWidget(glbl)
            self.nav_group_labels.append(glbl)
            for key in keys:
                _k, label, ic, _sub = _NAV_META[key]
                btn = QPushButton(label)
                btn.setProperty("kind", "nav")
                btn.setCheckable(True)
                btn.setIcon(icon(ic, "#94a3b8"))
                btn.setIconSize(QSize(18, 18))
                btn.setToolTip(f"{group_title} · {label}")
                btn.clicked.connect(lambda _checked=False, _k2=key: self.navigate(_k2))
                nav_lay.addWidget(btn)
                self.nav_buttons[key] = btn
                self.nav_labels[key] = label

        nav_lay.addStretch(1)
        nav_scroll.setWidget(nav_container)
        side_lay.addWidget(nav_scroll, 1)

        self.ver_lbl = QLabel(f"v{__version__} · 本地情报池已启用")
        self.ver_lbl.setStyleSheet("font-size: 10px; color: #5b6d87; padding: 4px 18px 2px 20px;")
        self.ver_lbl.setVisible(not self.sidebar_collapsed)
        side_lay.addWidget(self.ver_lbl)
        root_lay.addWidget(self.sidebar)

        # ==================== 右侧：顶栏 + 页面栈 ====================
        right = QWidget()
        right_lay = QVBoxLayout(right)
        right_lay.setContentsMargins(0, 0, 0, 0)
        right_lay.setSpacing(0)

        header = QFrame()
        header.setObjectName("HeaderBar")
        header.setFixedHeight(68)
        h_lay = QHBoxLayout(header)
        h_lay.setContentsMargins(22, 9, 20, 9)
        h_lay.setSpacing(10)

        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        self.header_title = QLabel("")
        self.header_title.setProperty("kind", "pageTitle")
        self.header_sub = QLabel("")
        self.header_sub.setProperty("kind", "muted")
        self.header_sub.setStyleSheet("font-size: 12px; color: #8fa1ba;")
        title_box.addWidget(self.header_title)
        title_box.addWidget(self.header_sub)
        h_lay.addLayout(title_box)
        h_lay.addStretch(1)

        self.env_chip = EnvStatusChip(lambda: self.navigate("settings"))
        h_lay.addWidget(self.env_chip)

        self.admin_btn = make_button("管理员运行", "", "admin", lambda: relaunch_admin_flow(self))
        self.admin_btn.setToolTip("以管理员身份重启，启用 SYN 扫描、-O 精确系统识别与完整进程连接归属")
        h_lay.addWidget(self.admin_btn)

        self.auth_cb = QCheckBox("已确认授权")
        self.auth_cb.setToolTip("内网/端口/Nmap 等主动探测前需确认的授权状态，本次运行期间有效")
        self.auth_cb.toggled.connect(self._on_auth_toggled)
        h_lay.addWidget(self.auth_cb)
        right_lay.addWidget(header)

        self.stack = QStackedWidget()
        self.pages: dict[str, object] = {
            "dashboard": DashboardPage(ctx, self.stack),
            "connections": ConnectionsPage(ctx, self.stack),
            "hosts": HostsPage(ctx, self.stack),
            "device": DeviceAnalysisPage(ctx, self.stack),
            "ports": PortScanPage(ctx, self.stack),
            "nmap": NmapPage(ctx, self.stack),
            "vuln": VulnScanPage(ctx, self.stack),
            "intel": IntelSummaryPage(ctx, self.stack),
            "cli": CliToolsPage(ctx, self.stack),
            "settings": SettingsPage(ctx, self.stack),
        }
        # 严格按 NAV_ITEMS 顺序装入 QStackedWidget，navigate() 通过索引切换
        for item in NAV_ITEMS:
            self.stack.addWidget(self.pages[item[0]])  # type: ignore[arg-type]
        right_lay.addWidget(self.stack, 1)
        root_lay.addWidget(right, 1)

        # ==================== 底部状态栏 ====================
        self.statusBar().showMessage("就绪 · 请在获得授权的网络范围内使用主动扫描")
        self.lbl_status_hosts = QPushButton("情报库：0 台设备 · 0 项活动风险")
        self.lbl_status_hosts.setObjectName("StatusLink")
        self.lbl_status_hosts.setFlat(True)
        self.lbl_status_hosts.setCursor(Qt.CursorShape.PointingHandCursor)
        self.lbl_status_hosts.setToolTip("查看情报汇总中心")
        self.lbl_status_hosts.clicked.connect(lambda: self.navigate("intel"))
        self.statusBar().addPermanentWidget(self.lbl_status_hosts)

        # ==================== 全局信号连接 ====================
        self._connect_ctx(ctx.navigate_requested, self.navigate)
        self._connect_ctx(ctx.nmap_requested, self._open_nmap)
        self._connect_ctx(ctx.cli_requested, self._open_cli)
        self._connect_ctx(ctx.portscan_requested, self._open_portscan)
        self._connect_ctx(ctx.device_requested, self._open_device)
        self._connect_ctx(ctx.vuln_requested, self._open_vuln)
        self._connect_ctx(ctx.log_message, self._on_log_message)
        self._connect_ctx(ctx.authorization_changed, self._sync_auth_checkbox)
        self._connect_ctx(ctx.environment_changed, self.refresh_status_badges)
        self._connect_ctx(ctx.env_probe_changed, self.refresh_status_badges)
        self._connect_ctx(ctx.hosts_bulk_changed, self._update_host_counter)
        self._connect_ctx(ctx.hosts_cleared, self._update_host_counter)
        self._connect_ctx(ctx.host_streamed, self._on_host_streamed)
        self._connect_ctx(ctx.intel_changed, self._update_host_counter)

        # 保持侧栏折叠状态与按钮文案一致（重建界面时也要恢复）
        if self.sidebar_collapsed:
            self._apply_sidebar_collapsed(True)

        self._built = True
        self._auth_sync = True
        self.auth_cb.setChecked(bool(self.ctx.authorized))
        self._auth_sync = False
        self.navigate(self.current_page_key if self.current_page_key in self.pages else "dashboard")
        self.refresh_status_badges()
        self._update_host_counter()

    # ---------------- 语言切换：重建界面 ----------------

    def _on_language_changed(self, _code: str) -> None:
        self.rebuild_ui()

    def rebuild_ui(self) -> None:
        """按当前语言重建全部界面：取消旧页面任务 → 断开信号 → 销毁旧控件 → 重建并恢复导航位置。"""

        page_key = self.current_page_key
        # 安全收尾旧页面：停定时器、标记销毁中、取消并断开后台 worker 信号、限时等待线程退出
        for page in list(self.pages.values()):
            try:
                page.shutdown_for_destroy()  # type: ignore[attr-defined]
            except AttributeError:
                try:
                    page.cancel_running()  # type: ignore[attr-defined]
                except Exception:
                    pass
            except Exception:
                pass
        self._disconnect_ctx()
        for btn in list(self.nav_buttons.values()):
            try:
                btn.clicked.disconnect()
            except (RuntimeError, TypeError):
                pass
        old = self.takeCentralWidget()
        sb = self.statusBar()
        sb.clearMessage()
        try:
            sb.removeWidget(self.lbl_status_hosts)
            self.lbl_status_hosts.deleteLater()
        except Exception:
            pass
        if old is not None:
            old.setParent(None)
            old.deleteLater()
        self.pages = {}
        self.nav_buttons = {}
        self._built = False
        self.current_page_key = page_key if page_key in {k for k, *_ in NAV_ITEMS} else "dashboard"
        self._build_ui()

    def _on_log_message(self, msg: str) -> None:
        self.statusBar().showMessage(msg, 10000)

    def _on_host_streamed(self, _h) -> None:
        self._update_host_counter()

    # ---------------- 后台自动收集与状态展示 ----------------

    def _start_background_auto_collect(self) -> None:
        """启动后静默汇总本机网卡/ARP/监听上下文与历史报告（可通过 ctx.startup_auto_collect 关闭，供测试隔离）。"""

        if not getattr(self.ctx, "startup_auto_collect", True):
            return

        def job(prog, cancel):
            r1 = self.ctx.intel.ingest_local_context(self.ctx.inventory, self.ctx.oui)
            r2 = self.ctx.intel.ingest_existing_reports(
                force=False,
                progress_cb=lambda p, m: prog(p, m),
                cancel_event=cancel,
            )
            return r1, r2

        self._startup_worker = self.ctx.start_function_worker(
            job, self,
            on_result=lambda res: (
                self.ctx.schedule_intel_signal(),
                self.ctx.intel_changed.emit(),
                self.statusBar().showMessage(
                    f"已完成初始情报汇聚（ARP 邻居 {res[0].get('arp_neighbors_total', 0)} 条，新导入报告 {res[1].get('imported_files', 0)} 个）", 10000
                ),
            ),
            on_progress=lambda p, m: self.statusBar().showMessage("后台自动收集情报：" + m, 3000),
        )

    def refresh_status_badges(self) -> None:
        """刷新顶栏环境状态条：Nmap / Npcap / 当前权限（合并到单个 Chip 内，避免多个胶囊与侧栏卡片重复）。"""

        adm = is_admin()
        self.admin_btn.setVisible(not adm)

        nmap = self.ctx.nmap_path
        nmap_ver_cached = self.ctx.get_nmap_version_text(nmap) if nmap else ""
        # nmap --version 子进程在后台线程查询，主线程只读缓存：缓存未就绪时先显示占位点，绝不在主线程 run_capture
        nmap_ok = bool(nmap)
        nmap_ver = nmap_ver_cached if nmap_ver_cached else ("读取中…" if nmap else "未找到")
        nmap_tip = nmap if nmap else "未找到 Nmap，请检查随包 nmap 目录或在设置页指定路径"

        npc = self.ctx.get_npcap_info_cached()
        npc_known = bool(npc)
        npc_running = bool(npc.get("running")) if npc_known else False
        npc_ver = npc.get("version") or ""
        if not npc_known:
            npc_tip = "正在后台检测 Npcap 驱动状态…"
        else:
            npc_tip = f"Npcap 运行中，版本 {npc_ver}，AdminOnly={npc.get('admin_only')}" if npc_running else "Npcap 未运行，ARP/SYN 扫描可能受限，点击前往设置页安装驱动"

        def dot(ok: bool, warn: bool = False) -> str:
            c = "#34d399" if ok else ("#fbbf24" if warn else "#f87171")
            return f"<span style='color:{c};'>●</span>"

        nmap_html = nmap_ver if (not nmap or nmap_ver_cached) else ""
        nmap_color = "#cbd5e1" if (not nmap or nmap_ver_cached) else "#94a3b8"
        npc_label = tr("Npcap 检测中…") if not npc_known else f"Npcap {tr('正常') if npc_running else tr('未运行')}"
        nmap_inner = ("Nmap " + nmap_html) if nmap_html else tr("Nmap 检测中…")
        perm_label = tr("管理员") if adm else tr("标准权限")
        html = (
            f"{dot(nmap_ok or not nmap, warn=bool(nmap and not nmap_ver_cached))} <span style='color:{nmap_color};'>{nmap_inner}</span>"
            f"&nbsp;&nbsp;&nbsp;"
            f"{dot(npc_running, warn=True) if npc_known else dot(False, warn=True)} <span style='color:#cbd5e1;'>{npc_label}</span>"
            f"&nbsp;&nbsp;&nbsp;"
            f"<span style='color:{'#34d399' if adm else '#94a3b8'};'>{perm_label}</span>"
        )
        self.env_chip.label.setText(html)
        self.env_chip.setToolTip(f"Nmap：{nmap_tip}\n{npc_tip}\n点击打开【设置与诊断】")

    def _update_host_counter(self) -> None:
        """更新状态栏常驻情报摘要（情报库设备数 + 未处理风险数）。"""

        try:
            dev_n = len(self.ctx.intel.list_devices())
            open_risks = len(self.ctx.intel.list_findings(status="open"))
            view_n = len(self.ctx.hosts)
            self.lbl_status_hosts.setText(f"情报库 {dev_n} 台设备（当前列表 {view_n}） · 待处理风险 {open_risks}")
            self.lbl_status_hosts.setToolTip("点击查看【情报汇总中心】")
        except Exception:
            self.lbl_status_hosts.setText(f"当前资产库：{len(self.ctx.hosts)} 台主机")

    # ---------------- 导航与侧栏折叠 ----------------

    def _apply_sidebar_collapsed(self, collapsed: bool) -> None:
        """按折叠状态刷新侧栏宽度、按钮文案与可见性（初始构建与 toggle 共用）。"""

        self.sidebar.setFixedWidth(66 if collapsed else 218)
        self.logo.collapsed = collapsed
        self.logo.update()
        if collapsed:
            self.collapse_btn.setText("»")
            self.collapse_btn.setToolTip("展开导航")
        else:
            self.collapse_btn.setText("« 收起导航")
            self.collapse_btn.setToolTip("收起导航")
        for lbl in self.nav_group_labels:
            lbl.setVisible(not collapsed)
        for key, btn in self.nav_buttons.items():
            btn.setText("" if collapsed else self.nav_labels[key])
            btn.setToolTip(self.nav_labels[key] if collapsed else btn.toolTip())
        self.ver_lbl.setVisible(not collapsed)

    def toggle_sidebar(self) -> None:
        """在展开（218px）与图标窄栏（66px）之间切换侧栏。"""

        self.sidebar_collapsed = not self.sidebar_collapsed
        self._apply_sidebar_collapsed(self.sidebar_collapsed)

    def navigate(self, key: str) -> None:
        """切换到指定页面并更新顶栏唯一标题与副标题。"""

        if key not in self.pages:
            return
        page = self.pages[key]
        self.current_page_key = key
        self.stack.setCurrentIndex([item[0] for item in NAV_ITEMS].index(key))
        for k, btn in self.nav_buttons.items():
            btn.blockSignals(True)
            btn.setChecked(k == key)
            btn.blockSignals(False)
        meta = _NAV_META[key]
        # 优先使用页面自身的标题与副标题（如 Nmap 工作台页面定义更精确的名称），回退到导航元数据
        title = getattr(page, "page_title", "") or meta[1]
        sub = getattr(page, "page_subtitle", "") or meta[3]
        self.header_title.setText(title)
        self.header_sub.setText(sub)
        self.on_page_switched(page)

    @staticmethod
    def on_page_switched(page) -> None:
        """通知目标页面被展示（兼容 offscreen/不弹窗测试场景下 hide/show 不触发的情况）。"""

        # 注意：QStackedWidget.setCurrentIndex 本身会触发 Qt 的 showEvent/hideEvent；
        # 这里不重复调用 on_show()，避免定时器重复 start 或重复刷新网络连接。

    # ---------------- 授权状态同步 ----------------

    def _on_auth_toggled(self, checked: bool) -> None:
        if self._auth_sync:
            return
        if checked:
            ok = self.ctx.require_authorization(self)
            if not ok:
                self._auth_sync = True
                self.auth_cb.setChecked(False)
                self._auth_sync = False
        else:
            self.ctx.set_authorized(False)

    def _sync_auth_checkbox(self, authorized: bool) -> None:
        self._auth_sync = True
        self.auth_cb.setChecked(authorized)
        self._auth_sync = False

    # ---------------- 跨页联动路由 ----------------

    def _open_nmap(self, target: str, preset: str, ports: str, auto_start: bool) -> None:
        self.navigate("nmap")
        page: NmapPage = self.pages["nmap"]  # type: ignore[assignment]
        page.configure_external(target, preset, ports, auto_start)

    def _open_cli(self, tool_id: str, values: dict, auto_run: bool) -> None:
        self.navigate("cli")
        page: CliToolsPage = self.pages["cli"]  # type: ignore[assignment]
        page.load_and_run(tool_id, values, auto_run)

    def _open_portscan(self, target: str, custom_ports: str, auto_start: bool) -> None:
        self.navigate("ports")
        page: PortScanPage = self.pages["ports"]  # type: ignore[assignment]
        page.configure_external(target, custom_ports, auto_start)

    def _open_device(self, ip: str) -> None:
        self.navigate("device")
        page: DeviceAnalysisPage = self.pages["device"]  # type: ignore[assignment]
        page.focus_device(ip)

    def _open_vuln(self, target_spec: str, auto_start: bool) -> None:
        self.navigate("vuln")
        page: VulnScanPage = self.pages["vuln"]  # type: ignore[assignment]
        page.configure_external(target_spec, auto_start)

    def closeEvent(self, event: QCloseEvent) -> None:
        # 退出前取消所有后台 worker、终止子进程树并 flush 持久情报库
        self.ctx.shutdown_all()
        event.accept()
