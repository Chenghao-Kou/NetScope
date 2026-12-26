r"""Qt 显示边界翻译层（v1.3.0）：让全部界面文本在进入控件前统一经过 `i18n.tr()`。

为什么放在控件边界而不是逐处改调用点：
- 全项目界面文案 2600+ 处（含动态 f-string、数据驱动的表格单元格、下拉项、提示框），逐处包裹风险高；
- Qt 控件设置文本的 API 就是唯一出口：构造参数、setText/addItem/addTab/addAction/setToolTip 等。
  在 `install_qt_translator()` 里统一包装这些方法，语言为 zh-CN 时直接透传（零翻译开销），
  为 en-US 时翻译后再写入控件，自绘文本（TrafficChart 等）在源码处直接调用 `tr()`。

关键兼容处理：
1. **逻辑判断用原文**：部分代码读取控件文本做业务比较（下拉框“全部协议”等）。
   `addItem/addItems` 会把中文原文存入自定义角色 `ZH_ROLE`；逻辑处用 `original_text(combo)` 取原文，
   保证英文界面下筛选/CLI 命令构建与中文界面行为完全一致。
2. **程序化选中**：`setCurrentText("中文项")` 在英文界面下找不到英文项，会按原文回退匹配。
3. **打包幂等**：所有包装只安装一次（`_INSTALLED` 守卫），并保留原函数引用。
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QIcon
from PySide6.QtWidgets import (
    QAbstractButton,
    QCheckBox,
    QComboBox,
    QDialogButtonBox,
    QFileDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QSpinBox,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QWidget,
)

from ..i18n import tr

_INSTALLED = False
# 自定义数据角色：保存下拉项的中文原文（供业务逻辑读取，不受界面语言影响）
ZH_ROLE = int(Qt.ItemDataRole.UserRole) + 57


def _t(value: Any) -> Any:
    """仅翻译字符串；非字符串原样返回。"""

    return tr(value) if isinstance(value, str) else value


def original_text(combo: QComboBox) -> str:
    """返回 QComboBox 当前项的**中文原文**（业务逻辑判断用，跨语言稳定）。"""

    idx = combo.currentIndex()
    if idx < 0:
        return combo.currentText()
    zh = combo.itemData(idx, ZH_ROLE)
    if isinstance(zh, str) and zh:
        return zh
    return combo.currentText()


def original_item_text(combo: QComboBox, index: int) -> str:
    zh = combo.itemData(index, ZH_ROLE)
    if isinstance(zh, str) and zh:
        return zh
    return combo.itemText(index)


def original_list_item_text(item: QListWidgetItem | None) -> str:
    """返回 QListWidgetItem 的中文原文（若已翻译显示）。"""

    if item is None:
        return ""
    zh = item.data(ZH_ROLE)
    if isinstance(zh, str) and zh:
        return zh
    return item.text()


# ---------------------------------------------------------------------------
# 包装工具
# ---------------------------------------------------------------------------

def _wrap(cls: type, method: str, arg_index: int = 0, *, remember_combo: bool = False) -> None:
    """包装 cls.method：把第 arg_index 个字符串参数翻译后再调用原方法（幂等）。"""

    orig = getattr(cls, method, None)
    if orig is None or getattr(orig, "_i18n_wrapped", False):
        return

    def wrapper(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        if len(args) > arg_index and isinstance(args[arg_index], str):
            zh = args[arg_index]
            if remember_combo and zh:
                try:
                    # 把中文原文存到该项的自定义角色，需先找/建项
                    if method == "insertItem":
                        idx = args[0] if isinstance(args[0], int) else -1
                        zh_idx = idx
                    else:
                        zh_idx = self.count() if method == "addItem" else -1
                    args = args[:arg_index] + (tr(zh),) + args[arg_index + 1 :]
                    ret = orig(self, *args, **kwargs)
                    if zh_idx >= 0:
                        self.setItemData(zh_idx, zh, ZH_ROLE)
                    return ret
                except Exception:
                    return orig(self, *args, **kwargs)
            args = args[:arg_index] + (tr(zh),) + args[arg_index + 1 :]
        return orig(self, *args, **kwargs)

    wrapper._i18n_wrapped = True  # type: ignore[attr-defined]
    setattr(cls, method, wrapper)


def _wrap_init(cls: type, arg_index: int = 0, *, lists: bool = False) -> None:
    """包装构造函数：翻译第 arg_index 个字符串参数（lists=True 时支持字符串列表）。"""

    orig = cls.__init__
    if getattr(orig, "_i18n_wrapped", False):
        return

    def __init__(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        if len(args) > arg_index:
            val = args[arg_index]
            if isinstance(val, str) and val:
                args = args[:arg_index] + (tr(val),) + args[arg_index + 1 :]
            elif lists and isinstance(val, (list, tuple)):
                args = args[:arg_index] + ([tr(x) if isinstance(x, str) else x for x in val],) + args[arg_index + 1 :]
        orig(self, *args, **kwargs)

    __init__._i18n_wrapped = True  # type: ignore[attr-defined]
    cls.__init__ = __init__  # type: ignore[assignment]


def _wrap_multi_arg(cls: type, method: str, arg_indices: tuple[int, ...]) -> None:
    """同时翻译多个位置的字符串参数（如 QMessageBox 的 title 与 text）。"""

    orig = getattr(cls, method, None)
    if orig is None or getattr(orig, "_i18n_wrapped", False):
        return

    def wrapper(*args, **kwargs):  # type: ignore[no-untyped-def]
        args = list(args)
        for i in arg_indices:
            if len(args) > i and isinstance(args[i], str):
                args[i] = tr(args[i])
        return orig(*args, **kwargs)

    wrapper._i18n_wrapped = True  # type: ignore[attr-defined]
    setattr(cls, method, wrapper)


# ---------------------------------------------------------------------------
# 安装翻译层
# ---------------------------------------------------------------------------

def install_qt_translator() -> None:
    """在创建任何界面控件之前调用一次：包装 Qt 文本设置 API，使全部界面文本自动按当前语言翻译。"""

    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True

    # ---- 构造参数（PySide6 的具体控件类需逐个包装，C++ 构造不会走 Python 基类包装） ----
    for _cls in (QLabel, QPushButton, QCheckBox, QRadioButton, QToolButton):
        _wrap_init(_cls, 0)
        _wrap(_cls, "setText")
    _wrap_init(QLineEdit, 0)
    _wrap_init(QTableWidgetItem, 0)
    _wrap_init(QListWidgetItem, 0)
    _wrap_init(QTreeWidgetItem, 0, lists=True)

    # ---- 通用 QWidget 属性（对子类同样生效） ----
    _wrap(QWidget, "setWindowTitle")
    _wrap(QWidget, "setToolTip")
    _wrap(QWidget, "setAccessibleName")
    _wrap(QWidget, "setWhatsThis")

    # ---- 输入类 ----
    _wrap(QLineEdit, "setPlaceholderText")
    _wrap(QPlainTextEdit, "setPlaceholderText")
    _wrap(QTextEdit, "setPlaceholderText")
    # 多行详情/预览文本（漏洞详情、OS 证据链、Nmap 预览等）：setPlainText 时整体经 tr()（内部自动按行翻译）
    _wrap(QPlainTextEdit, "setPlainText", 0)
    _wrap(QPlainTextEdit, "appendPlainText", 0)
    _wrap(QTextEdit, "setPlainText", 0)
    _wrap(QLineEdit, "setText")
    _wrap(QSpinBox, "setSuffix")
    _wrap(QSpinBox, "setPrefix")

    # ---- 下拉框：显示英文，同时把中文原文存入 ZH_ROLE 供逻辑读取 ----
    _wrap(QComboBox, "addItem", 0, remember_combo=True)
    _wrap(QComboBox, "insertItem", 1, remember_combo=True)
    _patch_combo_add_items()
    _patch_combo_set_current_text()

    # ---- 标签页 / 菜单 ----
    _patch_tab_widget()
    _patch_menu()

    # ---- 表格 / 列表 / 树 ----
    _wrap(QTableWidgetItem, "setText")
    _wrap(QTableWidgetItem, "setToolTip")
    _wrap(QListWidgetItem, "setText")
    _wrap(QListWidgetItem, "setToolTip")
    _patch_tree_item()
    _patch_headers()

    # ---- 状态栏 / 消息框 / 文件对话框 ----
    _wrap(QStatusBar, "showMessage", 0)
    _patch_message_boxes()
    _patch_file_dialogs()
    _patch_message_box_methods()
    _patch_form_layout()


def _patch_form_layout() -> None:
    """QFormLayout.addRow(str, field) 会在 C++ 侧内部创建 QLabel 而不经过 Python 包装：
    这里把字符串标签先 tr() 成 QLabel 再调用原方法（addRow(widget) 等其它重载原样透传）。"""

    from PySide6.QtWidgets import QFormLayout, QLayout

    orig = QFormLayout.addRow
    if getattr(orig, "_i18n_wrapped", False):
        return

    def addRow(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        # 仅处理 addRow(str, QWidget/QFormLayout/QLayout)：第一个参数是 str
        if len(args) >= 2 and isinstance(args[0], str) and isinstance(args[1], (QWidget, QLayout)):
            return orig(self, QLabel(tr(args[0])), args[1])
        return orig(self, *args, **kwargs)

    addRow._i18n_wrapped = True  # type: ignore[attr-defined]
    QFormLayout.addRow = addRow  # type: ignore[assignment]


def _patch_message_box_methods() -> None:
    """QMessageBox 实例方法 setText / setInformativeText / setDetailedText 与静态调用入口。"""

    for method in ("setText", "setInformativeText", "setDetailedText", "setButtonText"):
        orig = getattr(QMessageBox, method, None)
        if orig is None or getattr(orig, "_i18n_wrapped", False):
            continue

        def _inst(self, *args, _orig=orig):  # type: ignore[no-untyped-def]
            args = tuple(tr(a) if isinstance(a, str) else a for a in args)
            return _orig(self, *args)

        _inst._i18n_wrapped = True  # type: ignore[attr-defined]
        setattr(QMessageBox, method, _inst)

    for name in ("information", "warning", "critical", "question", "about"):
        orig = getattr(QMessageBox, name, None)
        if orig is None or getattr(orig, "_i18n_wrapped", False):
            continue

        def _static(parent, title="", text="", *args, _orig=orig, **kwargs):  # type: ignore[no-untyped-def]
            t = tr(title) if isinstance(title, str) else title
            x = tr(text) if isinstance(text, str) else text
            args = tuple(tr(a) if isinstance(a, str) else a for a in args)
            return _orig(parent, t, x, *args, **kwargs)

        _static._i18n_wrapped = True  # type: ignore[attr-defined]
        setattr(QMessageBox, name, staticmethod(_static))


def _patch_combo_add_items() -> None:
    orig = QComboBox.addItems
    if getattr(orig, "_i18n_wrapped", False):
        return

    def addItems(self, texts):  # type: ignore[no-untyped-def]
        for text in texts or []:
            self.addItem(text)
        _ = orig

    addItems._i18n_wrapped = True  # type: ignore[attr-defined]
    QComboBox.addItems = addItems  # type: ignore[assignment]

    orig_set_item_text = QComboBox.setItemText
    if not getattr(orig_set_item_text, "_i18n_wrapped", False):
        def setItemText(self, index, text):  # type: ignore[no-untyped-def]
            if isinstance(text, str) and text:
                ret = orig_set_item_text(self, index, tr(text))
                try:
                    self.setItemData(index, text, ZH_ROLE)
                except Exception:
                    pass
                return ret
            return orig_set_item_text(self, index, text)

        setItemText._i18n_wrapped = True  # type: ignore[attr-defined]
        QComboBox.setItemText = setItemText  # type: ignore[assignment]


def _patch_combo_set_current_text() -> None:
    """setCurrentText("中文") 在英文界面下按原文回退匹配，保证程序化选中不失效。"""

    orig = QComboBox.setCurrentText
    if getattr(orig, "_i18n_wrapped", False):
        return

    def setCurrentText(self, text):  # type: ignore[no-untyped-def]
        if isinstance(text, str):
            # 先按已翻译文本查找
            ret = orig(self, tr(text))
            if self.currentText() == tr(text) or not text:
                return ret
            # 回退：按中文原文在 ZH_ROLE 中匹配
            for i in range(self.count()):
                if self.itemData(i, ZH_ROLE) == text:
                    self.setCurrentIndex(i)
                    return None
            return ret
        return orig(self, text)

    setCurrentText._i18n_wrapped = True  # type: ignore[attr-defined]
    QComboBox.setCurrentText = setCurrentText  # type: ignore[assignment]


def _patch_tab_widget() -> None:
    orig_add = QTabWidget.addTab
    if not getattr(orig_add, "_i18n_wrapped", False):
        def addTab(self, widget, *args):  # type: ignore[no-untyped-def]
            if args and isinstance(args[0], str):
                args = (tr(args[0]),) + args[1:]
            return orig_add(self, widget, *args)

        addTab._i18n_wrapped = True  # type: ignore[attr-defined]
        QTabWidget.addTab = addTab  # type: ignore[assignment]

    orig_insert = QTabWidget.insertTab
    if not getattr(orig_insert, "_i18n_wrapped", False):
        def insertTab(self, index, widget, *args):  # type: ignore[no-untyped-def]
            if args and isinstance(args[0], str):
                args = (tr(args[0]),) + args[1:]
            return orig_insert(self, index, widget, *args)

        insertTab._i18n_wrapped = True  # type: ignore[attr-defined]
        QTabWidget.insertTab = insertTab  # type: ignore[assignment]

    orig_set = QTabWidget.setTabText
    if not getattr(orig_set, "_i18n_wrapped", False):
        def setTabText(self, index, text):  # type: ignore[no-untyped-def]
            return orig_set(self, index, tr(text) if isinstance(text, str) else text)

        setTabText._i18n_wrapped = True  # type: ignore[attr-defined]
        QTabWidget.setTabText = setTabText  # type: ignore[assignment]


def _patch_menu() -> None:
    orig = QMenu.addAction
    if getattr(orig, "_i18n_wrapped", False):
        return

    def addAction(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        if len(args) == 1 and isinstance(args[0], str):
            return orig(self, tr(args[0]))
        if len(args) >= 2 and isinstance(args[0], str):
            return orig(self, tr(args[0]), *args[1:])
        if len(args) >= 2 and isinstance(args[0], QIcon) and isinstance(args[1], str):
            return orig(self, args[0], tr(args[1]), *args[2:])
        return orig(self, *args, **kwargs)

    addAction._i18n_wrapped = True  # type: ignore[attr-defined]
    QMenu.addAction = addAction  # type: ignore[assignment]

    # QAction.setText / setToolTip / setIconText
    for method in ("setText", "setIconText", "setToolTip"):
        orig_m = getattr(QAction, method, None)
        if orig_m is None or getattr(orig_m, "_i18n_wrapped", False):
            continue

        def _set(self, text, _orig=orig_m):  # type: ignore[no-untyped-def]
            return _orig(self, tr(text) if isinstance(text, str) else text)

        _set._i18n_wrapped = True  # type: ignore[attr-defined]
        setattr(QAction, method, _set)


def _patch_tree_item() -> None:
    orig_set = QTreeWidgetItem.setText
    if not getattr(orig_set, "_i18n_wrapped", False):
        def setText(self, column, text):  # type: ignore[no-untyped-def]
            return orig_set(self, column, tr(text) if isinstance(text, str) else text)

        setText._i18n_wrapped = True  # type: ignore[attr-defined]
        QTreeWidgetItem.setText = setText  # type: ignore[assignment]

    orig_tip = QTreeWidgetItem.setToolTip
    if not getattr(orig_tip, "_i18n_wrapped", False):
        def setToolTip(self, column, tip):  # type: ignore[no-untyped-def]
            return orig_tip(self, column, tr(tip) if isinstance(tip, str) else tip)

        setToolTip._i18n_wrapped = True  # type: ignore[attr-defined]
        QTreeWidgetItem.setToolTip = setToolTip  # type: ignore[assignment]


def _patch_headers() -> None:
    orig_tbl = QTableWidget.setHorizontalHeaderLabels
    if not getattr(orig_tbl, "_i18n_wrapped", False):
        def setHorizontalHeaderLabels(self, labels):  # type: ignore[no-untyped-def]
            return orig_tbl(self, [tr(x) if isinstance(x, str) else x for x in labels])

        setHorizontalHeaderLabels._i18n_wrapped = True  # type: ignore[attr-defined]
        QTableWidget.setHorizontalHeaderLabels = setHorizontalHeaderLabels  # type: ignore[assignment]

    orig_tree = QTreeWidget.setHeaderLabels
    if not getattr(orig_tree, "_i18n_wrapped", False):
        def setHeaderLabels(self, labels):  # type: ignore[no-untyped-def]
            return orig_tree(self, [tr(x) if isinstance(x, str) else x for x in labels])

        setHeaderLabels._i18n_wrapped = True  # type: ignore[attr-defined]
        QTreeWidget.setHeaderLabels = setHeaderLabels  # type: ignore[assignment]


def _patch_message_boxes() -> None:
    for name in ("information", "warning", "critical", "question"):
        orig = getattr(QMessageBox, name, None)
        if orig is None or getattr(orig, "_i18n_wrapped", False):
            continue

        def _static(parent, title, text, *args, _orig=orig, **kwargs):  # type: ignore[no-untyped-def]
            t = tr(title) if isinstance(title, str) else title
            x = tr(text) if isinstance(text, str) else text
            if args:
                args = tuple(tr(a) if isinstance(a, str) else a for a in args)
            return _orig(parent, t, x, *args, **kwargs)

        _static._i18n_wrapped = True  # type: ignore[attr-defined]
        setattr(QMessageBox, name, staticmethod(_static))

    for method in ("setText", "setInformativeText", "setDetailedText"):
        orig = getattr(QMessageBox, method, None)
        if orig is None or getattr(orig, "_i18n_wrapped", False):
            continue

        def _inst(self, *args, _orig=orig):  # type: ignore[no-untyped-def]
            args = tuple(tr(a) if isinstance(a, str) else a for a in args)
            return _orig(self, *args)

        _inst._i18n_wrapped = True  # type: ignore[attr-defined]
        setattr(QMessageBox, method, _inst)


def _patch_file_dialogs() -> None:
    for name in ("getSaveFileName", "getOpenFileName", "getOpenFileNames"):
        orig = getattr(QFileDialog, name)
        if getattr(orig, "_i18n_wrapped", False):
            continue

        def _dlg(parent=None, caption="", directory="", flt="", *args, _orig=orig, **kwargs):  # type: ignore[no-untyped-def]
            c = tr(caption) if isinstance(caption, str) else caption
            f = tr(flt) if isinstance(flt, str) else flt
            return _orig(parent, c, directory, f, *args, **kwargs)

        _dlg._i18n_wrapped = True  # type: ignore[attr-defined]
        setattr(QFileDialog, name, staticmethod(_dlg))

    orig_dir = QFileDialog.getExistingDirectory
    if not getattr(orig_dir, "_i18n_wrapped", False):
        def _getdir(parent=None, caption="", directory="", *args, _orig=orig_dir, **kwargs):  # type: ignore[no-untyped-def]
            return _orig(parent, tr(caption) if isinstance(caption, str) else caption, directory, *args, **kwargs)

        _getdir._i18n_wrapped = True  # type: ignore[attr-defined]
        QFileDialog.getExistingDirectory = staticmethod(_getdir)
