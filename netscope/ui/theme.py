"""全局视觉主题与调色板令牌。

设计原则（详见项目根目录 DEVELOPMENT.md 第 7 章）：
1. 用 Surface 明度差（BG < Panel < Card）区分层级，弱化亮蓝边框，避免“盒子套盒子”切碎视线；
2. 主色为沉稳蓝 #2563eb / #3b82f6，主按钮纯色白字；青、绿、黄、红仅保留给状态语义；
3. 表头、副标题、ghost 辅助按钮统一退到灰蓝 (#94a3b8)，让表格数据与主行动成为视觉焦点；
4. 复选框 / 单选框由 NetScopeProxyStyle 矢量自绘，保证普通控件与列表项勾选外观一致且无外部图片依赖。
"""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen, QPalette
from PySide6.QtWidgets import QApplication, QProxyStyle, QStyle, QStyleFactory, QWidget

# ---- 调色板令牌（供 Python 代码中的自绘图表、状态文字等引用）----
BG = "#0b1220"
PANEL = "#101a2c"
CARD = "#131e30"
CARD_ALT = "#18253a"
BORDER = "rgba(148, 163, 184, 0.09)"
TEXT = "#e6edf7"
MUTED = "#94a3b8"
SUBTLE = "#64748b"
ACCENT = "#3b82f6"
ACCENT2 = "#6366f1"
PRIMARY_BG = "#2563eb"
GREEN = "#34d399"
AMBER = "#fbbf24"
RED = "#f87171"


class NetScopeProxyStyle(QProxyStyle):
    """自绘复选框与单选框指示器，避免 Fusion/QSS 下勾选符号丢失或风格不一。"""

    def __init__(self, base=None) -> None:
        super().__init__(base or QStyleFactory.create("Fusion"))

    def drawPrimitive(self, element, option, painter: QPainter, widget=None) -> None:  # noqa: N802
        if element in (QStyle.PrimitiveElement.PE_IndicatorCheckBox, QStyle.PrimitiveElement.PE_IndicatorItemViewItemCheck):
            painter.save()
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            side = min(15, max(12, min(option.rect.width(), option.rect.height())))
            rect = QRectF(option.rect.center().x() - side / 2, option.rect.center().y() - side / 2, side, side)
            enabled = bool(option.state & QStyle.StateFlag.State_Enabled)
            hover = bool(option.state & QStyle.StateFlag.State_MouseOver)
            is_on = bool(option.state & QStyle.StateFlag.State_On)
            partial = bool(option.state & QStyle.StateFlag.State_NoChange)

            bg = QColor(PRIMARY_BG) if is_on else QColor("#0d1626")
            border = QColor("#3b82f6") if (is_on or hover) else QColor("#475569")
            if not enabled:
                bg = QColor("#131c2c")
                border = QColor("#2b3648")
            painter.setPen(QPen(border, 1.2))
            painter.setBrush(bg)
            painter.drawRoundedRect(rect, 3.5, 3.5)

            if is_on and enabled:
                # 白字蓝底主色呼应：勾选勾号使用纯白保证对比度
                pen = QPen(QColor("#ffffff"), 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
                painter.setPen(pen)
                path = QPainterPath()
                path.moveTo(QPointF(rect.left() + 3.0, rect.top() + side * 0.53))
                path.lineTo(QPointF(rect.left() + side * 0.44, rect.bottom() - 3.2))
                path.lineTo(QPointF(rect.right() - 2.7, rect.top() + 3.0))
                painter.drawPath(path)
            elif partial:
                painter.setPen(QPen(QColor("#93c5fd"), 2.0))
                painter.drawLine(QPointF(rect.left() + 3.5, rect.center().y()), QPointF(rect.right() - 3.5, rect.center().y()))
            painter.restore()
            return

        if element == QStyle.PrimitiveElement.PE_IndicatorRadioButton:
            painter.save()
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            side = min(15, max(12, min(option.rect.width(), option.rect.height())))
            rect = QRectF(option.rect.center().x() - side / 2, option.rect.center().y() - side / 2, side, side)
            is_on = bool(option.state & QStyle.StateFlag.State_On)
            enabled = bool(option.state & QStyle.StateFlag.State_Enabled)
            painter.setPen(QPen(QColor("#3b82f6") if is_on else QColor("#475569"), 1.2))
            painter.setBrush(QColor("#0d1626"))
            painter.drawEllipse(rect)
            if is_on and enabled:
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QColor(PRIMARY_BG))
                inner = side * 0.56
                painter.drawEllipse(QRectF(rect.center().x() - inner / 2, rect.center().y() - inner / 2, inner, inner))
            painter.restore()
            return

        super().drawPrimitive(element, option, painter, widget)


def apply_app_style(app: QApplication) -> None:
    """应用 Fusion 基础风格、NetScopeProxyStyle、调色板与全局 QSS。"""

    app.setStyle(NetScopeProxyStyle(QStyleFactory.create("Fusion")))
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(BG))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(TEXT))
    pal.setColor(QPalette.ColorRole.Base, QColor("#0d1626"))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor("#101b2e"))
    pal.setColor(QPalette.ColorRole.ToolTipBase, QColor("#162238"))
    pal.setColor(QPalette.ColorRole.ToolTipText, QColor(TEXT))
    pal.setColor(QPalette.ColorRole.Text, QColor(TEXT))
    pal.setColor(QPalette.ColorRole.Button, QColor("#1a2940"))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(TEXT))
    pal.setColor(QPalette.ColorRole.BrightText, QColor("#ffffff"))
    pal.setColor(QPalette.ColorRole.Highlight, QColor("#2563eb"))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor("#64748b"))
    app.setPalette(pal)
    app.setStyleSheet(DARK_QSS)


def enable_dark_titlebar(widget: QWidget) -> None:
    """在 Windows 10/11 上请求 DWM 使用深色窗口标题栏（失败静默忽略）。"""

    import sys

    if sys.platform != "win32":
        return
    try:
        import ctypes

        hwnd = int(widget.winId())
        value = ctypes.c_int(1)
        # 20 是 Win10 20H1+ / Win11 的 DWMWA_USE_IMMERSIVE_DARK_MODE，19 兼容旧版 Win10
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(value), ctypes.sizeof(value))
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 19, ctypes.byref(value), ctypes.sizeof(value))
    except Exception:
        pass


DARK_QSS = f"""
* {{
    font-family: "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
    font-size: 13px;
    outline: none;
}}
QMainWindow, QDialog, QWidget {{
    background-color: {BG};
    color: {TEXT};
}}
QWidget#RootContainer {{ background-color: {BG}; }}

/* ---- 主框架：侧栏与顶栏 ---- */
QFrame#Sidebar {{
    background-color: #0d1626;
    border-right: 1px solid rgba(148, 163, 184, 0.08);
}}
QFrame#HeaderBar {{
    background-color: #0e1829;
    border-bottom: 1px solid rgba(148, 163, 184, 0.08);
}}
QFrame#EnvStatusChip {{
    background-color: #121e31;
    border: 1px solid rgba(148, 163, 184, 0.12);
    border-radius: 7px;
}}
QFrame#EnvStatusChip:hover {{
    border-color: rgba(59, 130, 246, 0.45);
    background-color: #15243b;
}}

/* ---- 卡片与内嵌容器：弱化边框，禁止套娃式亮框 ---- */
QFrame#Card {{
    background-color: {CARD};
    border: 1px solid rgba(148, 163, 184, 0.09);
    border-radius: 10px;
}}
QFrame#Card[focusCard="true"] {{
    background-color: #142136;
    border: 1px solid rgba(59, 130, 246, 0.26);
}}
QFrame#InnerBox {{
    background-color: rgba(11, 20, 35, 0.42);
    border: 1px solid rgba(148, 163, 184, 0.07);
    border-radius: 8px;
}}
QFrame#EngineCard {{
    background-color: #101a2c;
    border: 1px solid rgba(148, 163, 184, 0.11);
    border-radius: 9px;
}}
QFrame#EngineCard:hover {{
    border-color: rgba(148, 163, 184, 0.24);
}}
QFrame#EngineCard[checked="true"] {{
    background-color: rgba(37, 99, 235, 0.12);
    border: 1px solid rgba(59, 130, 246, 0.52);
}}
QFrame#EngineCard[checked="true"]:hover {{
    border-color: rgba(96, 165, 250, 0.78);
}}

QLabel {{
    background: transparent;
    color: {TEXT};
}}
QLabel[kind="muted"] {{ color: {MUTED}; font-size: 12px; }}
QLabel[kind="subtle"] {{ color: {SUBTLE}; font-size: 11px; }}
QLabel[kind="pageTitle"] {{ color: #f8fafc; font-size: 20px; font-weight: 700; }}
QLabel[kind="cardTitle"] {{ color: #e8eef8; font-size: 14px; font-weight: 600; }}
QLabel[kind="sectionLabel"] {{ color: #9fb0c9; font-size: 12px; font-weight: 600; }}
QLabel[kind="navGroup"] {{
    color: #64748b;
    font-size: 11px;
    font-weight: 600;
    padding: 11px 20px 3px 20px;
}}
QLabel[kind="mono"] {{ font-family: Consolas, "JetBrains Mono", monospace; color: #b8d4f5; }}

/* ---- 按钮三级体系：primary 唯一高亮 / 默认次级 / ghost 弱辅助 ---- */
QPushButton {{
    background-color: #1a2940;
    border: 1px solid rgba(148, 163, 184, 0.15);
    color: #dbe7f7;
    border-radius: 7px;
    padding: 6px 12px;
    min-height: 20px;
}}
QPushButton:hover {{ background-color: #223552; border-color: rgba(148, 163, 184, 0.28); }}
QPushButton:pressed {{ background-color: #152237; }}
QPushButton:disabled {{ background-color: #111b2c; color: #526179; border-color: rgba(148, 163, 184, 0.07); }}
QPushButton::menu-indicator {{
    subcontrol-origin: padding;
    subcontrol-position: center right;
    right: 7px;
    width: 10px;
}}

QPushButton[kind="primary"] {{
    background-color: {PRIMARY_BG};
    border: 1px solid {PRIMARY_BG};
    color: #ffffff;
    font-weight: 600;
    padding: 7px 16px;
}}
QPushButton[kind="primary"]:hover {{ background-color: #3b82f6; border-color: #3b82f6; }}
QPushButton[kind="primary"]:pressed {{ background-color: #1d4ed8; }}
QPushButton[kind="primary"]:disabled {{ background-color: #1b3158; border-color: #1b3158; color: #7f97bd; }}

QPushButton[kind="danger"] {{
    background-color: rgba(185, 52, 68, 0.14);
    border: 1px solid rgba(248, 113, 113, 0.32);
    color: #fca5a5;
}}
QPushButton[kind="danger"]:hover {{ background-color: rgba(220, 60, 76, 0.24); border-color: rgba(248, 113, 113, 0.5); }}
QPushButton[kind="danger"]:disabled {{ background-color: rgba(30, 40, 56, 0.35); color: #526179; border-color: rgba(148, 163, 184, 0.08); }}

QPushButton[kind="ghost"] {{
    background-color: transparent;
    border: 1px solid transparent;
    color: #94a3b8;
    padding: 5px 10px;
}}
QPushButton[kind="ghost"]:hover {{ background-color: rgba(148, 163, 184, 0.09); color: #e2e8f0; border-color: transparent; }}

QPushButton[kind="nav"] {{
    text-align: left;
    padding: 7px 12px 7px 17px;
    margin: 1px 10px;
    border-radius: 7px;
    background-color: transparent;
    border: none;
    border-left: 3px solid transparent;
    color: #a3b3c9;
    font-size: 13px;
    font-weight: 500;
}}
QPushButton[kind="nav"]:hover {{ background-color: rgba(148, 163, 184, 0.06); color: #e2e8f0; }}
QPushButton[kind="nav"]:checked {{
    background-color: rgba(37, 99, 235, 0.15);
    border-left: 3px solid #3b82f6;
    color: #f8fafc;
    font-weight: 600;
}}

/* 折叠面板标题按钮（CollapsibleSection） */
QPushButton#SectionToggle {{
    text-align: left;
    background-color: transparent;
    border: none;
    border-top: 1px solid rgba(148, 163, 184, 0.08);
    border-radius: 0;
    padding: 8px 2px;
    color: #cbd5e1;
    font-weight: 600;
    font-size: 12px;
}}
QPushButton#SectionToggle:hover {{ background-color: transparent; color: #ffffff; }}

/* 状态栏可点击链接按钮 */
QPushButton#StatusLink {{
    background-color: transparent;
    border: none;
    color: #94a3b8;
    font-size: 12px;
    padding: 2px 8px;
}}
QPushButton#StatusLink:hover {{ color: #60a5fa; background-color: rgba(59, 130, 246, 0.08); }}

/* ---- 输入控件 ---- */
QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {{
    background-color: #0b1423;
    border: 1px solid rgba(148, 163, 184, 0.16);
    border-radius: 7px;
    color: #e6edf7;
    padding: 5px 9px;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
}}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus {{
    border-color: #3b82f6;
}}
QLineEdit:disabled, QSpinBox:disabled, QComboBox:disabled {{
    color: #526179;
    background-color: #0e1727;
    border-color: rgba(148, 163, 184, 0.08);
}}
QPlainTextEdit[mono="true"], QTextEdit[mono="true"] {{
    font-family: Consolas, "JetBrains Mono", "Courier New", monospace;
    font-size: 12px;
}}

QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox QAbstractItemView {{
    background-color: #142034;
    border: 1px solid rgba(148, 163, 184, 0.2);
    selection-background-color: #2563eb;
    color: #e6edf7;
    padding: 4px;
}}

QCheckBox, QRadioButton {{
    spacing: 7px;
    color: #d5e0f0;
    background: transparent;
}}
QCheckBox:disabled, QRadioButton:disabled {{ color: #526179; }}

QGroupBox {{
    border: 1px solid rgba(148, 163, 184, 0.10);
    border-radius: 8px;
    margin-top: 11px;
    padding-top: 10px;
    font-weight: 600;
    font-size: 12px;
    color: #cbd5e1;
    background-color: rgba(11, 20, 35, 0.28);
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 5px;
}}

/* ---- 表格 / 树：灰蓝表头退后，内容为主 ---- */
QTableWidget, QTreeWidget {{
    background-color: #0d1626;
    alternate-background-color: #0f192b;
    border: 1px solid rgba(148, 163, 184, 0.10);
    border-radius: 8px;
    gridline-color: transparent;
    color: #e2eaf6;
}}
QTableWidget::item, QTreeWidget::item {{
    padding: 5px 7px;
    border-bottom: 1px solid rgba(148, 163, 184, 0.05);
}}
QTableWidget::item:selected, QTreeWidget::item:selected {{
    background-color: rgba(37, 99, 235, 0.28);
    color: #ffffff;
}}
QTableWidget::item:hover, QTreeWidget::item:hover {{
    background-color: rgba(59, 130, 246, 0.10);
}}
QHeaderView::section {{
    background-color: #111d30;
    color: #94a8c4;
    font-weight: 600;
    font-size: 12px;
    padding: 8px 7px;
    border: none;
    border-bottom: 1px solid rgba(148, 163, 184, 0.12);
    border-right: 1px solid rgba(148, 163, 184, 0.04);
}}

/* ---- 现代下划线标签页 ---- */
QTabWidget::pane {{
    border: 1px solid rgba(148, 163, 184, 0.10);
    border-radius: 8px;
    top: 0px;
    background-color: #0d1626;
}}
QTabBar::tab {{
    background-color: transparent;
    color: #94a3b8;
    border: none;
    border-bottom: 2px solid transparent;
    padding: 8px 14px;
    margin-right: 4px;
}}
QTabBar::tab:selected {{
    background-color: transparent;
    color: #60a5fa;
    border-bottom: 2px solid #3b82f6;
    font-weight: 600;
}}
QTabBar::tab:hover {{ color: #e2e8f0; }}

QProgressBar {{
    background-color: #0b1423;
    border: 1px solid rgba(148, 163, 184, 0.12);
    border-radius: 5px;
    text-align: center;
    color: #cbd5e1;
    font-size: 11px;
    min-height: 12px;
    max-height: 16px;
}}
QProgressBar::chunk {{
    background-color: #2563eb;
    border-radius: 4px;
}}

/* ---- 滚动条 / 分割器 / 菜单 / 列表 ---- */
QScrollBar:vertical {{ background: transparent; width: 9px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: rgba(100, 116, 139, 0.45); border-radius: 4px; min-height: 28px; }}
QScrollBar::handle:vertical:hover {{ background: rgba(148, 163, 184, 0.65); }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 9px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: rgba(100, 116, 139, 0.45); border-radius: 4px; min-width: 28px; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}

QSplitter::handle {{ background-color: rgba(148, 163, 184, 0.08); }}
QSplitter::handle:hover {{ background-color: rgba(59, 130, 246, 0.4); }}
QSplitter::handle:horizontal {{ width: 2px; }}
QSplitter::handle:vertical {{ height: 2px; }}

QToolTip {{
    background-color: #162238;
    color: #e6edf7;
    border: 1px solid rgba(148, 163, 184, 0.22);
    padding: 6px;
}}
QMenu {{
    background-color: #142034;
    border: 1px solid rgba(148, 163, 184, 0.2);
    padding: 5px;
}}
QMenu::item {{ padding: 6px 22px; border-radius: 5px; }}
QMenu::item:selected {{ background-color: #2563eb; }}

QListWidget {{
    background-color: #0d1626;
    border: 1px solid rgba(148, 163, 184, 0.10);
    border-radius: 8px;
}}
QListWidget::item {{ padding: 5px 8px; border-radius: 5px; }}
QListWidget::item:selected {{ background-color: rgba(37, 99, 235, 0.26); color: #ffffff; }}
QListWidget::item:hover {{ background-color: rgba(148, 163, 184, 0.08); }}

QToolButton {{
    background-color: #1a2940;
    border: 1px solid rgba(148, 163, 184, 0.15);
    color: #dbe7f7;
    border-radius: 7px;
    padding: 5px 8px 5px 10px;
}}
QToolButton:hover {{ background-color: #223552; }}
QToolButton::menu-indicator {{
    subcontrol-position: right center;
    right: 5px;
    width: 10px;
}}

/* ---- 状态胶囊（收敛为柔和低透明）---- */
QLabel[kind="pill"] {{ border-radius: 9px; padding: 1px 8px; font-size: 11px; font-weight: 600; }}
QLabel[kind="pill"][tone="ok"] {{ background-color: rgba(52, 211, 153, 0.11); color: #34d399; border: 1px solid rgba(52, 211, 153, 0.25); }}
QLabel[kind="pill"][tone="warn"] {{ background-color: rgba(251, 191, 36, 0.10); color: #fbbf24; border: 1px solid rgba(251, 191, 36, 0.25); }}
QLabel[kind="pill"][tone="danger"] {{ background-color: rgba(248, 113, 113, 0.11); color: #f87171; border: 1px solid rgba(248, 113, 113, 0.28); }}
QLabel[kind="pill"][tone="info"] {{ background-color: rgba(59, 130, 246, 0.12); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.28); }}
QLabel[kind="pill"][tone="muted"] {{ background-color: rgba(148, 163, 184, 0.07); color: #94a3b8; border: 1px solid rgba(148, 163, 184, 0.14); }}

QStatusBar {{
    background-color: #0d1626;
    border-top: 1px solid rgba(148, 163, 184, 0.08);
    color: #94a3b8;
    font-size: 12px;
}}
QScrollArea {{ border: none; background: transparent; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
"""
