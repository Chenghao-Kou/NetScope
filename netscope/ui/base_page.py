"""业务页面基类 BasePage 与后台任务生命周期辅助。

所有页面继承 BasePage 后通过 self.root（QVBoxLayout）放置控件；
页面发起的 QThread worker 与外部进程 worker 统一由基类登记，页面销毁时随 Qt 对象树释放。
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFileDialog, QLabel, QMessageBox, QVBoxLayout, QWidget

from ..models import HostInfo
from ..workers import FunctionWorker, StreamProcessWorker
from .state import AppContext
from .widgets import choose_save_path


def safe_cancel(worker: Any) -> None:
    if worker is None:
        return
    try:
        worker.cancel()
    except (RuntimeError, AttributeError):
        pass


def safe_running(worker: Any) -> bool:
    if worker is None:
        return False
    try:
        return bool(worker.isRunning())
    except RuntimeError:
        return False


class BasePage(QWidget):
    page_title = ""
    page_subtitle = ""

    def __init__(self, ctx: AppContext, parent=None) -> None:
        super().__init__(parent)
        self.ctx = ctx
        self._fn_workers: list[FunctionWorker] = []
        self._proc_workers: list[StreamProcessWorker] = []
        self._task_started_at: float = 0.0
        self.root = QVBoxLayout(self)
        # 页面标题与副标题统一由 MainWindow 顶栏展示，内容区不再重复绘制大标题
        self.root.setContentsMargins(20, 14, 20, 12)
        self.root.setSpacing(11)

    def run_task(
        self,
        fn: Callable,
        on_result=None,
        on_progress=None,
        on_error=None,
        pass_emitter: bool = False,
        on_event=None,
    ) -> FunctionWorker:
        def _result(value: Any) -> None:
            if on_result is not None:
                on_result(value)

        def _err(msg: str) -> None:
            if on_error is not None:
                on_error(msg)
            else:
                QMessageBox.warning(self, "操作未完成", msg)

        w = self.ctx.start_function_worker(fn, self, _result, on_progress, _err, pass_emitter, on_event)
        self._fn_workers.append(w)
        w.finished.connect(lambda: self._forget(self._fn_workers, w))
        return w

    def run_process(
        self,
        command: list[str],
        on_line=None,
        on_finished=None,
        on_failed=None,
        cwd: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> StreamProcessWorker:
        def _fin(code: int, elapsed: float, cancelled: bool) -> None:
            self._forget(self._proc_workers, w)
            if on_finished is not None:
                on_finished(code, elapsed, cancelled)

        def _fail(msg: str) -> None:
            if on_failed is not None:
                on_failed(msg)
            else:
                QMessageBox.warning(self, "无法启动程序", msg)

        w = self.ctx.start_stream_worker(command, self, cwd=cwd, extra_env=extra_env, on_line=on_line, on_finished=_fin, on_failed=_fail)
        self._proc_workers.append(w)
        return w

    @staticmethod
    def _forget(bucket: list, item: Any) -> None:
        try:
            if item in bucket:
                bucket.remove(item)
        except Exception:
            pass

    def any_task_running(self) -> bool:
        return any(safe_running(w) for w in (*self._fn_workers, *self._proc_workers))

    def cancel_running(self) -> None:
        for w in list(self._fn_workers):
            safe_cancel(w)
        for w in list(self._proc_workers):
            safe_cancel(w)

    def run_export_async(
        self,
        fn,
        *,
        label: str = "导出",
        on_success=None,
        on_error=None,
    ) -> None:
        """通用后台导出辅助：报告生成（HTML/CSV/JSON/XML 拼装）与写盘可能在数据量大时耗时数百毫秒到数秒，
        统一下放到后台 worker 执行，完成后回主线程调用 on_success(结果) 更新提示或打开浏览器，绝不让主线程卡住。

        - fn：无参可调用对象，在后台线程运行，返回值原样传给 on_success；
        - 异常自动弹窗提示（也可传 on_error 自定义）。
        """

        from PySide6.QtWidgets import QMessageBox

        def _err(msg: str) -> None:
            if on_error is not None:
                on_error(msg)
            else:
                QMessageBox.warning(self, f"{label}失败", msg)

        self.run_task(lambda _p, _c: fn(), on_result=on_success, on_error=_err)

    def show_text_export_dialog(self, content: str, default_name: str = "export.txt") -> None:
        path = choose_save_path(self, default_name, "文本文件 (*.txt)")
        if path:
            Path(path).write_text(content, encoding="utf-8-sig")
            self.ctx.log_message.emit(f"已导出：{path}")

    def export_host_set(self, hosts: list[HostInfo], prefix: str = "netscope_hosts") -> None:
        from ..reports import export_hosts

        path = choose_save_path(
            self,
            f"{prefix}_{time.strftime('%Y%m%d_%H%M%S')}.csv",
            "Excel CSV (*.csv);;JSON (*.json);;HTML 交互报告 (*.html)",
        )
        if not path:
            return
        low = path.lower()
        fmt = "html" if low.endswith(".html") else ("json" if low.endswith(".json") else "csv")
        snapshot = list(hosts)

        def done(out) -> None:
            self.ctx.log_message.emit(f"已导出 {len(snapshot)} 台主机到：{out}")

        self.run_export_async(lambda: export_hosts(snapshot, path, fmt), label="导出主机资产", on_success=done)

    def show_text_dialog(self, title: str, content: str) -> None:
        from PySide6.QtWidgets import QApplication, QDialog, QHBoxLayout, QPlainTextEdit, QPushButton

        dlg = QDialog(self)
        dlg.setWindowTitle(title)
        dlg.resize(820, 560)
        lay = QVBoxLayout(dlg)
        view = QPlainTextEdit()
        view.setReadOnly(True)
        view.setProperty("mono", True)
        view.setPlainText(content)
        lay.addWidget(view, 1)
        btn_row = QHBoxLayout()
        copy_btn = QPushButton("复制全部")
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(view.toPlainText()))
        btn_row.addWidget(copy_btn)
        close_btn = QPushButton("关闭")
        close_btn.clicked.connect(dlg.accept)
        btn_row.addStretch(1)
        btn_row.addWidget(close_btn)
        lay.addLayout(btn_row)
        dlg.exec()

    def on_show(self) -> None:
        """页面变为可见时的钩子（默认空实现；子类用于启动刷新定时器）。"""

    def on_hide(self) -> None:
        """页面被切走时的钩子（子类在此停止定时器，避免后台无谓刷新）。"""

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.on_show()

    def hideEvent(self, event) -> None:
        super().hideEvent(event)
        self.on_hide()
