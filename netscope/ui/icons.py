from __future__ import annotations

import math
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap, QRadialGradient

# 纯 QPainter 矢量图标：避免字体缺字与 PyInstaller 图标插件问题
_ICONS = {
    "dashboard", "network", "radar", "ports", "nmap", "terminal", "settings",
    "shield", "play", "stop", "refresh", "export", "search", "copy", "admin",
    "folder", "download", "info", "wifi", "monitor", "clock", "globe", "layers",
}


def _stroke(p: QPainter, color: str, width: float = 1.8) -> QPen:
    pen = QPen(QColor(color), width, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    return pen


def draw_glyph(p: QPainter, name: str, color: str = "#9fd6ff") -> None:
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.setPen(_stroke(p, color))
    p.setBrush(Qt.BrushStyle.NoBrush)
    c = QColor(color)

    if name == "dashboard":
        for x, y, w, h in ((3, 3, 8, 8), (14, 3, 7, 5), (14, 11, 7, 10), (3, 14, 8, 7)):
            p.drawRoundedRect(QRectF(x, y, w, h), 1.6, 1.6)
    elif name == "network" or name == "layers":
        for cx, cy in ((12, 5), (5, 18), (19, 18)):
            p.drawEllipse(QPointF(cx, cy), 3, 3)
        p.drawLine(QPointF(10, 7), QPointF(6.5, 15.5))
        p.drawLine(QPointF(14, 7), QPointF(17.5, 15.5))
        p.drawLine(QPointF(8, 18), QPointF(16, 18))
    elif name == "radar":
        p.drawEllipse(QPointF(12, 12), 9, 9)
        p.drawEllipse(QPointF(12, 12), 4.5, 4.5)
        p.drawLine(QPointF(12, 12), QPointF(18.5, 5.5))
        p.setBrush(QBrush(c))
        p.drawEllipse(QPointF(17, 15.5), 1.6, 1.6)
    elif name == "ports" or name == "nmap":
        p.drawRoundedRect(QRectF(3, 5, 18, 14), 2.2, 2.2)
        for x in (7, 10, 13):
            p.drawLine(QPointF(x, 19), QPointF(x, 22))
        p.drawLine(QPointF(7, 10), QPointF(17, 10))
        p.drawLine(QPointF(7, 14), QPointF(13, 14))
        if name == "nmap":
            p.setBrush(QBrush(c))
            p.drawEllipse(QPointF(17, 14), 1.3, 1.3)
    elif name == "terminal":
        p.drawRoundedRect(QRectF(2.5, 4, 19, 16), 2.4, 2.4)
        p.drawPolyline([QPointF(6, 9), QPointF(9, 12), QPointF(6, 15)])
        p.drawLine(QPointF(11, 15), QPointF(16, 15))
    elif name == "settings":
        p.drawEllipse(QPointF(12, 12), 3.4, 3.4)
        for i in range(8):
            a = math.radians(i * 45)
            p.drawLine(QPointF(12 + math.cos(a) * 5.2, 12 + math.sin(a) * 5.2), QPointF(12 + math.cos(a) * 8.6, 12 + math.sin(a) * 8.6))
        p.drawEllipse(QPointF(12, 12), 7.2, 7.2)
    elif name == "shield":
        path = QPainterPath(QPointF(12, 2.5))
        path.lineTo(20, 6)
        path.lineTo(19, 13.5)
        path.cubicTo(18.5, 17.5, 15, 20, 12, 21.5)
        path.cubicTo(9, 20, 5.5, 17.5, 5, 13.5)
        path.lineTo(4, 6)
        path.closeSubpath()
        p.drawPath(path)
        p.drawPolyline([QPointF(8.8, 12), QPointF(11, 14.2), QPointF(15.4, 9.6)])
    elif name == "play":
        p.setBrush(QBrush(c))
        p.drawPolygon([QPointF(7, 4.5), QPointF(20, 12), QPointF(7, 19.5)])
    elif name == "stop":
        p.setBrush(QBrush(c))
        p.drawRoundedRect(QRectF(5.5, 5.5, 13, 13), 1.8, 1.8)
    elif name == "refresh":
        p.drawArc(QRectF(4, 4, 16, 16), 35 * 16, 265 * 16)
        p.drawPolyline([QPointF(15.5, 3.2), QPointF(20.2, 5.5), QPointF(18.5, 10)])
    elif name in ("export", "download"):
        down = name == "download"
        if down:
            p.drawLine(QPointF(12, 3), QPointF(12, 14))
            p.drawPolyline([QPointF(7.5, 10), QPointF(12, 14.5), QPointF(16.5, 10)])
        else:
            p.drawLine(QPointF(12, 15), QPointF(12, 3.5))
            p.drawPolyline([QPointF(7.5, 8), QPointF(12, 3.5), QPointF(16.5, 8)])
        p.drawLine(QPointF(4, 16), QPointF(4, 20.5))
        p.drawLine(QPointF(4, 20.5), QPointF(20, 20.5))
        p.drawLine(QPointF(20, 20.5), QPointF(20, 16))
    elif name == "search":
        p.drawEllipse(QPointF(10.5, 10.5), 6.5, 6.5)
        p.drawLine(QPointF(15.5, 15.5), QPointF(21, 21))
    elif name == "copy":
        p.drawRoundedRect(QRectF(8, 8, 12, 12), 1.8, 1.8)
        p.drawRoundedRect(QRectF(4, 4, 12, 12), 1.8, 1.8)
    elif name == "admin":
        p.drawRoundedRect(QRectF(5, 10, 14, 11), 2, 2)
        p.drawArc(QRectF(7.5, 3, 9, 10), 0, 180 * 16)
        p.setBrush(QBrush(c))
        p.drawEllipse(QPointF(12, 15), 1.5, 1.5)
    elif name == "folder":
        path = QPainterPath(QPointF(3, 6))
        path.lineTo(9.5, 6)
        path.lineTo(11.5, 8)
        path.lineTo(21, 8)
        path.lineTo(21, 19)
        path.lineTo(3, 19)
        path.closeSubpath()
        p.drawPath(path)
    elif name == "wifi":
        p.drawArc(QRectF(3, 4, 18, 18), 40 * 16, 100 * 16)
        p.drawArc(QRectF(6.5, 8.5, 11, 11), 40 * 16, 100 * 16)
        p.setBrush(QBrush(c))
        p.drawEllipse(QPointF(12, 18.5), 1.8, 1.8)
    elif name == "monitor":
        p.drawRoundedRect(QRectF(2.5, 4, 19, 13), 2, 2)
        p.drawLine(QPointF(9, 21), QPointF(15, 21))
        p.drawLine(QPointF(12, 17), QPointF(12, 21))
        p.drawPolyline([QPointF(5.5, 12), QPointF(9, 12), QPointF(11, 8.5), QPointF(14, 13.5), QPointF(18.5, 12)])
    elif name == "clock":
        p.drawEllipse(QPointF(12, 12), 9, 9)
        p.drawLine(QPointF(12, 6.5), QPointF(12, 12))
        p.drawLine(QPointF(12, 12), QPointF(16, 14))
    elif name == "globe":
        p.drawEllipse(QPointF(12, 12), 9, 9)
        p.drawEllipse(QPointF(12, 12), 4.2, 9)
        p.drawLine(QPointF(3, 12), QPointF(21, 12))
    else:
        p.drawEllipse(QPointF(12, 12), 8, 8)
        p.drawLine(QPointF(12, 8), QPointF(12, 12))
        p.drawLine(QPointF(12, 15.5), QPointF(12, 16))


def icon(name: str, color: str = "#9fd6ff") -> QIcon:
    pm = QPixmap(64, 64)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.scale(64 / 24.0, 64 / 24.0)
    draw_glyph(p, name, color)
    p.end()
    return QIcon(pm)


def render_app_pixmap(size: int = 256) -> QPixmap:
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    s = size / 256.0
    p.scale(s, s)

    grad = QLinearGradient(0, 0, 256, 256)
    grad.setColorAt(0, QColor("#142742"))
    grad.setColorAt(1, QColor("#0d1526"))
    p.setPen(QPen(QColor("#2c537f"), 3))
    p.setBrush(QBrush(grad))
    p.drawRoundedRect(QRectF(8, 8, 240, 240), 54, 54)

    rg = QRadialGradient(128, 128, 100)
    rg.setColorAt(0, QColor(64, 205, 255, 45))
    rg.setColorAt(1, QColor(64, 205, 255, 0))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(rg))
    p.drawEllipse(QPointF(128, 128), 104, 104)

    p.setBrush(Qt.BrushStyle.NoBrush)
    for radius, alpha in ((88, 120), (60, 165), (32, 210)):
        p.setPen(QPen(QColor(92, 212, 255, alpha), 4))
        p.drawEllipse(QPointF(128, 128), radius, radius)

    # 雷达扫描扇面
    sweep = QPainterPath(QPointF(128, 128))
    sweep.arcTo(QRectF(40, 40, 176, 176), -12, 68)
    sweep.closeSubpath()
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(78, 210, 255, 58))
    p.drawPath(sweep)
    p.setPen(QPen(QColor("#66e0ff"), 6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    a = math.radians(-12)
    p.drawLine(QPointF(128, 128), QPointF(128 + math.cos(a) * 88, 128 - math.sin(a) * 88))

    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#7cf3d0"))
    for x, y, r in ((164, 92, 9), (96, 156, 7), (172, 166, 6.5)):
        p.drawEllipse(QPointF(x, y), r, r)
    p.setBrush(QColor("#ffffff"))
    p.drawEllipse(QPointF(128, 128), 8, 8)

    p.end()
    return pm


def app_icon() -> QIcon:
    return QIcon(render_app_pixmap(256))


def save_ico(path: str | Path) -> bool:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    return render_app_pixmap(256).save(str(p), "ICO")
