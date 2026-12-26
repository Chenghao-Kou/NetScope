from __future__ import annotations

import concurrent.futures
import copy
import threading
import time
import weakref
from typing import Any, Callable

import shiboken6
from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtWidgets import QMessageBox, QWidget


def _callback_target_alive(cb: Any) -> bool:
    """检查回调所绑定的 QObject（含闭包中捕获的页面 self）是否仍存活。

    运行时切换语言会销毁全部旧页面并重建；若后台任务稍后完成，绝不能把回调投递给
    已 deleteLater 的旧页面，否则触发 `RuntimeError` 或 Qt 原生访问违例。
    """

    if not callable(cb):
        return False
    inst = getattr(cb, "__self__", None)
    if isinstance(inst, QObject) and not shiboken6.isValid(inst):
        return False
    for cell in getattr(cb, "__closure__", None) or ():
        try:
            val = cell.cell_contents
        except ValueError:
            continue
        if isinstance(val, QObject) and not shiboken6.isValid(val):
            return False
    return True

from ..cli_catalog import check_cli_availability
from ..config import load_settings, save_settings
from ..intel import IntelEngine
from ..inventory import SystemInventory
from ..models import HostInfo
from ..oui import OUIDatabase
from ..utils import find_nmap, get_npcap_info, run_capture
from ..vuln_scan import get_nuclei_templates_status
from ..workers import FunctionWorker, StreamProcessWorker


class AppContext(QObject):
    host_streamed = Signal(object)  # HostInfo 快照
    hosts_bulk_changed = Signal()
    hosts_cleared = Signal()
    authorization_changed = Signal(bool)
    environment_changed = Signal()
    log_message = Signal(str)

    navigate_requested = Signal(str)
    nmap_requested = Signal(str, str, str, bool)  # target, preset_id, ports, auto_start
    cli_requested = Signal(str, dict, bool)  # tool_id, values, auto_run
    portscan_requested = Signal(str, str, bool)  # target, custom_ports, auto_start
    device_requested = Signal(str)  # ip -> 设备分析台
    vuln_requested = Signal(str, bool)  # target_spec, auto_start -> 漏洞扫描页
    intel_changed = Signal()
    # 后台环境探测（Nmap --version / sc.exe query npcap）完成通知；以及后台入库任务完成后回到主线程的回调信号
    env_probe_changed = Signal()
    # 界面语言切换通知（zh-CN / en-US）；主窗口监听后重建界面
    language_changed = Signal(str)
    _intel_done_signal = Signal(object, object)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.settings: dict[str, Any] = load_settings()
        # 启动语言：--lang > NETSCOPE_LANG > settings.json language > zh-CN；在创建任何界面控件前生效
        from .. import i18n

        self.language: str = i18n.detect_startup_language(self.settings.get("language"))
        i18n.set_language(self.language, notify=False)
        self.settings["language"] = self.language
        self.inventory = SystemInventory()
        self.oui = OUIDatabase(find_nmap(self.settings.get("nmap_path", "")))
        self.intel = IntelEngine(oui=self.oui, inventory=self.inventory)
        self._intel_timer = QTimer(self)
        self._intel_timer.setSingleShot(True)
        self._intel_timer.setInterval(450)
        self._intel_timer.timeout.connect(self.intel_changed.emit)
        self.auto_intel_enabled = True
        self.startup_auto_collect = True
        self.hosts: dict[str, HostInfo] = {}
        self.authorized = False
        self._active_threads: set[object] = set()

        # ---- 主线程隔离基础设施（v1.2.1 新增）----
        # Qt 规定所有 QWidget 只能在 GUI 主线程操作，因此“把 UI 线程剥离出来”的正确工程实现是：
        # 主线程只做微秒级的内存合并与控件属性赋值，把 intel 入库 / JSON 序列化落盘 / 子进程探测全部放到后台专用线程。
        # 1) 情报写入采用单线程 Executor 串行执行：既严格保证入库先后 FIFO 顺序（快照先后不乱），
        #    又避免多个线程同时 flush() 抢同一个 .tmp 文件导致互踩；
        # 2) 环境子进程探测单独放到另一个 2 线程小池，绝不阻塞情报串行队列，也绝不在主线程启动子进程。
        self._hosts_lock = threading.RLock()
        self._intel_executor = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="ns-intel-io")
        self._sys_probe_executor = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="ns-sys-probe")
        self._futures_lock = threading.Lock()
        self._intel_futures: set[concurrent.futures.Future] = set()
        self._probe_lock = threading.Lock()
        self._nmap_ver_cache: dict[str, str] = {}
        self._nmap_ver_pending: set[str] = set()
        self._npcap_cache: dict[str, Any] = {}
        self._npcap_cache_ts = 0.0
        self._npcap_pending = False
        # 其他后台缓存：CLI 可用性（多次 shutil.which 遍历 PATH）、Nuclei 模板数量（rglob 1.4 万个 yaml）、
        # OUI 统计（可能解析数 MB IEEE CSV）。全部由后台线程计算后经信号回主线程刷新界面。
        self._cli_cache: dict[str, dict[str, str]] = {}
        self._cli_pending: set[str] = set()
        self._tpl_cache: tuple[str, int] | None = None
        self._tpl_pending = False
        self._oui_info_cache: tuple[int, bool] | None = None
        self._oui_pending = False
        self._shutting_down = False
        # 跨线程信号默认 AutoConnection 自动排队回 AppContext 所在主线程执行，UI 回调安全
        self._intel_done_signal.connect(self._dispatch_intel_done)

        # 本机路由/ipconfig 后台预热：刷新完成后发信号，让主机/端口/Nmap/CLI 等页面自动补上默认网关与网段。
        # 用弱引用持有 AppContext，避免 SystemInventory._listeners 强引用形成引用环导致 ctx 无法被回收。
        _ctx_ref = weakref.ref(self)

        def _on_inventory_refresh() -> None:
            c = _ctx_ref()
            if c is not None:
                c._safe_emit(c.env_probe_changed)

        self.inventory.add_refresh_listener(_on_inventory_refresh)
        self.inventory.warm_up_async()
        # OUI 前缀库后台预加载（避免首次打开设置页/主线程查询时解析文件）
        self._sys_probe_executor.submit(self._warm_oui)

    def _warm_oui(self) -> None:
        try:
            _ = len(self.oui.db)
        except Exception:
            pass

    @property
    def nmap_path(self) -> str:
        return find_nmap(self.settings.get("nmap_path", ""))

    def set_language(self, lang: str) -> str:
        """运行时切换界面语言：更新 i18n 全局语言、落盘 settings.json 并通知主窗口重建界面。"""

        from .. import i18n

        code = i18n.normalize_language(lang)
        self.language = code
        self.settings["language"] = code
        i18n.set_language(code, notify=False)
        self.persist_settings_async()
        self.language_changed.emit(code)
        return code

    def save_settings(self) -> None:
        """保存设置：主线程只更新内存引用并立即派发 environment_changed（界面马上生效），
        settings.json 落盘与 OUI 库重载放到后台线程（OUI 重载可能解析数 MB CSV，绝不能卡主线程）。"""

        nmap_cur = self.nmap_path
        self.intel.oui = self.oui
        self.intel.inventory = self.inventory
        self.environment_changed.emit()

        def _persist() -> None:
            try:
                save_settings(self.settings)
                if self.oui.nmap_path != nmap_cur:
                    self.oui.nmap_path = nmap_cur
                    self.oui.reload()
            except Exception:
                pass
            self._safe_emit(self.env_probe_changed)

        if self._shutting_down:
            _persist()
        else:
            self._sys_probe_executor.submit(_persist)

    def persist_settings_async(self) -> None:
        """仅把 settings.json 异步落盘（不触发界面环境刷新），供后台/扫描前静默保存使用。"""

        if self._shutting_down:
            save_settings(self.settings)
            return
        self._sys_probe_executor.submit(lambda: save_settings(self.settings))
        _ = None

    def schedule_intel_signal(self) -> None:
        if not self._intel_timer.isActive():
            self._intel_timer.start()

    def set_authorized(self, value: bool) -> None:
        if self.authorized != value:
            self.authorized = value
            self.authorization_changed.emit(self.authorized)

    def require_authorization(self, parent: QWidget | None) -> bool:
        if self.authorized:
            return True
        box = QMessageBox(parent)
        box.setWindowTitle("网络扫描授权确认")
        box.setIcon(QMessageBox.Icon.Question)
        box.setText("请确认扫描目标处于你的授权范围内")
        box.setInformativeText(
            "NetScope 的内网发现、端口扫描和 Nmap 探测会对目标网络发送探测数据包。\n\n"
            "• 请只扫描你自己的设备、家庭/实验室网络，或已获得明确授权的网络。\n"
            "• 大范围扫描、激进时序或高风险脚本会再次弹出确认。\n"
            "• 本确认在本次软件运行期间有效，可随时在顶部工具栏取消勾选。"
        )
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
        box.button(QMessageBox.StandardButton.Yes).setText("我确认拥有授权，继续")
        box.button(QMessageBox.StandardButton.Cancel).setText("取消")
        box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        ok = box.exec() == QMessageBox.StandardButton.Yes
        if ok:
            self.set_authorized(True)
        return ok

    @staticmethod
    def confirm_risk(parent: QWidget | None, title: str, messages: list[str], confirm_text: str = "我已了解风险，继续执行") -> bool:
        box = QMessageBox(parent)
        box.setWindowTitle(title)
        box.setIcon(QMessageBox.Icon.Warning)
        box.setText("执行前请确认以下风险事项")
        box.setInformativeText("\n\n".join(f"• {m}" for m in messages))
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
        box.button(QMessageBox.StandardButton.Yes).setText(confirm_text)
        box.button(QMessageBox.StandardButton.Cancel).setText("取消")
        box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        return box.exec() == QMessageBox.StandardButton.Yes

    # ---------------- 后台情报写入队列与环境探测缓存（主线程零 I/O 隔离层） ----------------

    @staticmethod
    def _safe_emit(signal, *args) -> None:
        """在后台线程安全发射 Qt 信号：对象已随窗口销毁时静默忽略 RuntimeError，避免线程异常刷屏。"""

        try:
            signal.emit(*args)
        except RuntimeError:
            pass

    def _dispatch_intel_done(self, callback, payload) -> None:
        """在主线程执行后台任务完成后的 UI 回调（通过 Qt 信号自动跨线程排队到主线程）。

        执行前检查回调闭包/绑定对象是否已被 Qt 销毁（例如切换语言重建后残留的旧页面回调）。
        """

        if not _callback_target_alive(callback):
            return
        try:
            callback(payload)
        except RuntimeError:
            # 对象恰好在检查后被销毁：静默忽略，绝不让主线程事件循环崩溃
            pass
        except Exception as exc:
            self._safe_emit(self.log_message, f"入库完成回调异常：{type(exc).__name__}: {exc}")

    def submit_intel_task(self, fn: Callable[[], Any], on_done: Callable[[Any], None] | None = None) -> None:
        """把对情报池的写/落盘操作投递到专用单线程后台队列（FIFO 串行），主线程立即返回。"""

        if self._shutting_down:
            # 关闭阶段不再排队，直接在当前调用线程同步完成，确保退出数据不丢失
            result = fn()
            if on_done is not None:
                on_done(result)
            return

        def _wrapped() -> Any:
            try:
                result = fn()
            except Exception as exc:
                # 后台入库异常不能静默吞掉：记入 errors.log 并提示，但不中断后续队列
                try:
                    from ..config import APP_DATA_DIR

                    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
                    with (APP_DATA_DIR / "errors.log").open("a", encoding="utf-8") as fh:
                        fh.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] [intel-bg] {type(exc).__name__}: {exc}\n")
                except OSError:
                    pass
                result = None
            if on_done is not None:
                self._safe_emit(self._intel_done_signal, on_done, result)
            return result

        fut = self._intel_executor.submit(_wrapped)
        with self._futures_lock:
            self._intel_futures.add(fut)

        def _cleanup(f: concurrent.futures.Future) -> None:
            with self._futures_lock:
                self._intel_futures.discard(f)

        fut.add_done_callback(_cleanup)

    def flush_intel_async(self) -> None:
        """供 QTimer 等主线程定时器调用：把 flush() 放到后台串行队列执行，避免在主线程 json.dumps 与写盘。"""

        self.submit_intel_task(self.intel.flush)

    def submit_bg_task(self, fn: Callable[[], Any], on_done: Callable[[Any], None] | None = None) -> None:
        """提交通用后台任务到系统探测线程池；on_done(result) 会经 Qt 信号排队回主线程执行（可安全操作控件）。"""

        if self._shutting_down:
            return

        def _wrapped() -> Any:
            try:
                result = fn()
            except Exception as exc:
                try:
                    from ..config import APP_DATA_DIR

                    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
                    with (APP_DATA_DIR / "errors.log").open("a", encoding="utf-8") as fh:
                        fh.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] [bg-task] {type(exc).__name__}: {exc}\n")
                except OSError:
                    pass
                result = None
            if on_done is not None:
                self._safe_emit(self._intel_done_signal, on_done, result)
            return result

        self._sys_probe_executor.submit(_wrapped)

    def wait_intel_idle(self, timeout: float = 5.0) -> bool:
        """等待已投递的后台情报任务全部执行完（仅供测试或退出流程在主线程调用，切勿在队列工作线程自身调用）。"""

        with self._futures_lock:
            pending = list(self._intel_futures)
        if not pending:
            return True
        done, not_done = concurrent.futures.wait(pending, timeout=timeout)
        _ = done
        return not not_done

    def get_nmap_version_text(self, nmap_path: str, force: bool = False) -> str:
        """返回缓存的 Nmap 版本号；首次未缓存（或 force=True）时在后台线程执行 nmap --version 并回传信号。"""

        if not nmap_path:
            return ""
        if not force and nmap_path in self._nmap_ver_cache:
            return self._nmap_ver_cache[nmap_path]
        with self._probe_lock:
            if nmap_path not in self._nmap_ver_pending:
                self._nmap_ver_pending.add(nmap_path)

                def _probe() -> None:
                    ver = ""
                    try:
                        _code, out, _err = run_capture([nmap_path, "--version"], timeout=4)
                        first = out.splitlines()[0] if out else ""
                        ver = first.replace("Nmap version ", "").split()[0] if first else ""
                    except Exception:
                        ver = ""
                    self._nmap_ver_cache[nmap_path] = ver or "可用"
                    with self._probe_lock:
                        self._nmap_ver_pending.discard(nmap_path)
                    # 缓存写入完成后才发信号；调用方读取函数因命中缓存直接返回，绝不无限重入
                    self._safe_emit(self.env_probe_changed)

                self._sys_probe_executor.submit(_probe)
        return ""

    def get_npcap_info_cached(self, ttl: float = 15.0, force: bool = False) -> dict[str, Any]:
        """返回缓存的 Npcap 状态；后台线程周期刷新（内部含 sc.exe query npcap 子进程），主线程永不直接调用。"""

        now = time.monotonic()
        with self._probe_lock:
            if (not self._npcap_cache and not self._npcap_pending) or (not self._npcap_pending and (force or now - self._npcap_cache_ts > ttl)):
                self._npcap_pending = True

                def _probe() -> None:
                    try:
                        info = get_npcap_info()
                    except Exception:
                        info = {}
                    self._npcap_cache = info or {}
                    self._npcap_cache_ts = time.monotonic()
                    with self._probe_lock:
                        self._npcap_pending = False
                    self._safe_emit(self.env_probe_changed)

                self._sys_probe_executor.submit(_probe)
        return dict(self._npcap_cache)

    def get_cli_availability_cached(self, nmap_path: str, force: bool = False) -> dict[str, str]:
        """返回缓存的命令行工具可用性表；未缓存（或 force）时后台执行 PATH 查找，完成后发 env_probe_changed。"""

        key = nmap_path or ""
        if not force and key in self._cli_cache:
            return dict(self._cli_cache[key])
        with self._probe_lock:
            if key not in self._cli_pending:
                self._cli_pending.add(key)

                def _probe() -> None:
                    try:
                        avail = check_cli_availability(nmap_path)
                    except Exception:
                        avail = {}
                    self._cli_cache[key] = avail
                    with self._probe_lock:
                        self._cli_pending.discard(key)
                    self._safe_emit(self.env_probe_changed)

                self._sys_probe_executor.submit(_probe)
        return dict(self._cli_cache.get(key, {}))

    def get_nuclei_templates_cached(self, force: bool = False) -> tuple[str, int] | None:
        """返回缓存的 (模板目录, yaml 数量)；递归统计 1.4 万个文件较慢，只在后台线程执行一次并缓存。"""

        if not force and self._tpl_cache is not None:
            return self._tpl_cache
        with self._probe_lock:
            if not self._tpl_pending:
                self._tpl_pending = True

                def _probe() -> None:
                    try:
                        res = get_nuclei_templates_status()
                    except Exception:
                        res = ("", 0)
                    self._tpl_cache = (str(res[0]), int(res[1]))
                    with self._probe_lock:
                        self._tpl_pending = False
                    self._safe_emit(self.env_probe_changed)

                self._sys_probe_executor.submit(_probe)
        return self._tpl_cache

    def get_oui_info_cached(self, force: bool = False) -> tuple[int, bool] | None:
        """返回缓存的 (OUI 前缀条数, 是否已合并 IEEE CSV)；首次访问触发一次后台加载，不阻塞主线程。"""

        if not force and self._oui_info_cache is not None:
            return self._oui_info_cache
        with self._probe_lock:
            if not self._oui_pending:
                self._oui_pending = True

                def _probe() -> None:
                    try:
                        count, has_ieee = self.oui.source_info()
                    except Exception:
                        count, has_ieee = (0, False)
                    self._oui_info_cache = (int(count), bool(has_ieee))
                    with self._probe_lock:
                        self._oui_pending = False
                    self._safe_emit(self.env_probe_changed)

                self._sys_probe_executor.submit(_probe)
        return self._oui_info_cache

    # ---------------- 主机合并与情报入库（主线程只更新内存字典，入库异步后台化） ----------------

    def _merge_into_session(self, h: HostInfo) -> HostInfo:
        """仅合并到会话主机字典 self.hosts（加锁保护纯内存操作），返回该主机快照的深拷贝。"""

        with self._hosts_lock:
            if h.ip in self.hosts:
                self.hosts[h.ip].merge(h)
            else:
                self.hosts[h.ip] = copy.deepcopy(h)
            return copy.deepcopy(self.hosts[h.ip])

    def merge_host(self, h: HostInfo, emit: bool = True, source_label: str = "实时扫描流") -> HostInfo:
        snapshot = self._merge_into_session(h)
        if self.auto_intel_enabled:
            # intel.ingest_hosts 包含锁内合并与节流写盘，必须放到后台串行队列，绝不在信号槽（主线程）同步执行
            self.submit_intel_task(
                lambda snap=snapshot, lbl=source_label: self.intel.ingest_hosts(
                    [snap], kind="stream", label=lbl, ports_observed=bool(snap.ports), snapshot=False
                )
            )
            self.schedule_intel_signal()
        if emit:
            self.host_streamed.emit(snapshot)
        return snapshot

    def merge_hosts_bulk(
        self,
        hosts: list[HostInfo],
        label: str = "扫描结果汇总",
        kind: str = "bulk",
        ports_observed: bool | None = None,
        snapshot: bool = True,
        tested_ports_map: dict | None = None,
    ) -> None:
        if hosts:
            merged_inputs = [self._merge_into_session(h) for h in hosts if isinstance(h, HostInfo) and h.ip]
            if self.auto_intel_enabled:
                # 全端口测试集与资产详情合并统一在后台执行，主线程不再承担任何批量入库耗时
                self.submit_intel_task(
                    lambda items=merged_inputs: self.intel.ingest_hosts(
                        items, kind=kind, label=label, ports_observed=ports_observed, snapshot=snapshot, tested_ports_map=tested_ports_map
                    )
                )
                self.schedule_intel_signal()
        self.hosts_bulk_changed.emit()

    def _ingest_findings_sync(self, findings: list, hosts: list[HostInfo] | None, label: str) -> dict:
        """纯同步入库与落盘实现（在后台工作线程内运行，不直接由 UI 主线程调用）。"""

        merged_inputs: list[HostInfo] = []
        for h in (hosts or []):
            if isinstance(h, HostInfo) and h.ip:
                merged_inputs.append(self._merge_into_session(h))
        if merged_inputs and self.auto_intel_enabled:
            self.intel.ingest_hosts(merged_inputs, kind="vuln_scan", label=label, ports_observed=False, snapshot=False)
        st = self.intel.ingest_findings(findings, label=label)
        self.intel.flush()
        return st

    def ingest_findings_and_hosts(self, findings: list, hosts: list[HostInfo] | None = None, label: str = "漏洞扫描结果") -> dict:
        """同步兼容入口（测试/脚本用）；UI 回调请优先使用 submit_findings_and_hosts 异步入口避免阻塞主线程。"""

        st = self._ingest_findings_sync(findings, hosts, label)
        self.hosts_bulk_changed.emit()
        # 统一走 450ms 单发防抖合并 intel_changed，避免绕过防抖直接 emit 导致多页连环重绘
        self.schedule_intel_signal()
        return st

    def submit_findings_and_hosts(
        self,
        findings: list,
        hosts: list[HostInfo] | None = None,
        label: str = "漏洞扫描结果",
        on_done: Callable[[dict], None] | None = None,
    ) -> None:
        """异步入库漏洞发现与富化主机：后台完成合并、落盘与 flush，结果通过信号回主线程回调 on_done(st)。"""

        # findings 是数据模型对象列表，深拷贝一份快照避免 worker 结束后修改原列表引起后台竞争
        f_snap = copy.deepcopy(list(findings or []))
        h_snap = [copy.deepcopy(h) for h in (hosts or []) if isinstance(h, HostInfo)]

        def _after(st: dict) -> None:
            # 在主线程执行（经 _intel_done_signal 排队回来）
            self._safe_emit(self.hosts_bulk_changed)
            self.schedule_intel_signal()
            if _callback_target_alive(on_done):
                try:
                    on_done(st)
                except RuntimeError:
                    pass

        self.submit_intel_task(lambda: self._ingest_findings_sync(f_snap, h_snap, label), on_done=_after)

    def clear_hosts(self) -> None:
        with self._hosts_lock:
            self.hosts.clear()
        self.hosts_cleared.emit()

    # ---- 后台线程生命周期管理 ----
    def start_function_worker(
        self,
        fn,
        owner: QWidget,
        on_result=None,
        on_progress=None,
        on_error=None,
        pass_emitter: bool = False,
        on_event=None,
    ) -> FunctionWorker:
        # 关键：QThread 绝不设置 parent 为页面控件！否则页面销毁（如运行时切换语言重建界面）时，
        # Qt 会连带销毁仍在运行的子 QThread，触发 "QThread: Destroyed while thread is still running" 崩溃。
        # 改为由 self._active_threads 强引用持有，线程真正结束（QThread.finished）后再 deleteLater 回收。
        w = FunctionWorker(fn, parent=None, pass_emitter=pass_emitter)
        self._active_threads.add(w)
        if on_result is not None:
            w.result.connect(on_result)
        if on_progress is not None:
            w.progress.connect(on_progress)
        if on_event is not None:
            w.event.connect(on_event)
        ctx_ref = weakref.ref(self)
        w_ref = weakref.ref(w)
        if on_error is not None:
            w.error.connect(on_error)
        else:
            def _default_err(msg: str, _c=ctx_ref) -> None:
                c = _c()
                if c is not None:
                    c._safe_emit(c.log_message, f"后台任务异常：{msg}")

            w.error.connect(_default_err)

        def _done(_c=ctx_ref, _w=w_ref) -> None:
            c = _c()
            wo = _w()
            if c is not None and wo is not None:
                try:
                    c._active_threads.discard(wo)
                except Exception:
                    pass
            if wo is not None and shiboken6.isValid(wo):
                try:
                    wo.deleteLater()
                except RuntimeError:
                    pass

        w.finished.connect(_done)
        w.start()
        return w

    def start_stream_worker(
        self,
        command: list[str],
        owner: QWidget,
        cwd: str | None = None,
        extra_env: dict[str, str] | None = None,
        on_line=None,
        on_finished=None,
        on_failed=None,
    ) -> StreamProcessWorker:
        # 与 FunctionWorker 相同：不设 parent=owner，防止页面销毁连带销毁运行中的子进程线程
        w = StreamProcessWorker(command, cwd=cwd, extra_env=extra_env, parent=None)
        self._active_threads.add(w)
        if on_line is not None:
            w.line.connect(on_line)
        if on_finished is not None:
            w.finished_code.connect(on_finished)
        ctx_ref = weakref.ref(self)
        w_ref = weakref.ref(w)
        if on_failed is not None:
            w.failed_to_start.connect(on_failed)
        else:
            def _default_fail(msg: str, _c=ctx_ref) -> None:
                c = _c()
                if c is not None:
                    c._safe_emit(c.log_message, f"无法启动进程：{msg}")

            w.failed_to_start.connect(_default_fail)

        def _done(*_args, _c=ctx_ref, _w=w_ref) -> None:
            # 绑定在 QThread.finished 上（在 run() 完全返回后触发），保证 deleteLater 发生在线程退出之后
            c = _c()
            wo = _w()
            if c is not None and wo is not None:
                try:
                    c._active_threads.discard(wo)
                except Exception:
                    pass
            if wo is not None and shiboken6.isValid(wo):
                try:
                    wo.deleteLater()
                except RuntimeError:
                    pass

        w.finished.connect(_done)
        w.start()
        return w

    def shutdown_all(self) -> None:
        """退出清理：先取消后台扫描 worker，再有界等待情报写入队列排空并做最终落盘（绝不丢已入库数据）。"""

        self._shutting_down = True
        for w in list(self._active_threads):
            try:
                if hasattr(w, "cancel"):
                    w.cancel()
            except Exception:
                pass

        deadline = time.monotonic() + 2.5
        for w in list(self._active_threads):
            remain_ms = max(0, int((deadline - time.monotonic()) * 1000))
            if remain_ms <= 0:
                break
            try:
                w.wait(remain_ms)
            except Exception:
                pass

        # 等待已排队的异步入库任务执行完毕（最多 3 秒），随后强制最终 flush 到磁盘
        try:
            self.wait_intel_idle(timeout=3.0)
        except Exception:
            pass
        try:
            self.intel.flush()
        except Exception:
            pass
        try:
            self._intel_executor.shutdown(wait=False)
            self._sys_probe_executor.shutdown(wait=False)
        except Exception:
            pass
