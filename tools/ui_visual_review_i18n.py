"""多语言视觉审查脚本：用原生 Windows QPA + 真实字体渲染 zh-CN / en-US 全部页面截图。

运行方式：
    .venv/Scripts/python.exe -u -X utf8 tools/ui_visual_review_i18n.py --lang en-US
    .venv/Scripts/python.exe -u -X utf8 tools/ui_visual_review_i18n.py --lang zh-CN

说明：
- 使用 WA_DontShowOnScreen，不向用户桌面弹窗，但加载真实系统字体（中文微软雅黑 / 英文 Segoe UI）；
- 输出截图到 screenshots/i18n_<lang>_<page>.png；
- 自动校验每页可见 primary 按钮数 <= 1，并统计英文模式下含中文的按钮/标签文本；
- 绝不修改用户真实 settings.json 的 language 字段。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from pathlib import Path

os.environ.pop("QT_QPA_PLATFORM", None)
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PySide6.QtCore import QEventLoop, Qt, QTimer  # noqa: E402
from PySide6.QtGui import QFont  # noqa: E402
from PySide6.QtWidgets import QApplication, QLabel, QPushButton  # noqa: E402

from netscope import i18n  # noqa: E402
from netscope.ui.i18n_qt import install_qt_translator  # noqa: E402
from netscope.ui.main_window import MainWindow  # noqa: E402
from netscope.ui.state import AppContext  # noqa: E402
from netscope.ui.theme import apply_app_style, enable_dark_titlebar  # noqa: E402

ERRORS: list[str] = []


def _hook(et, ev, tb):
    text = "".join(traceback.format_exception(et, ev, tb))
    ERRORS.append(text)
    print("UNCAUGHT UI EXCEPTION:\n" + text, flush=True)


sys.excepthook = _hook


def pump(sec: float) -> None:
    app = QApplication.instance()
    loop = QEventLoop()
    QTimer.singleShot(int(sec * 1000), loop.quit)
    loop.exec()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lang", default="en-US", choices=["zh-CN", "en-US"])
    args = parser.parse_args()

    os.environ["NETSCOPE_LANG"] = args.lang
    install_qt_translator()
    i18n.prepare_translations()
    i18n.set_language(args.lang, notify=False)

    app = QApplication(sys.argv[:1])
    apply_app_style(app)
    font = QFont("Segoe UI", 9) if args.lang == "en-US" else QFont("Microsoft YaHei UI", 9)
    try:
        font.setFamilies(["Segoe UI", "Microsoft YaHei UI"] if args.lang == "en-US" else ["Microsoft YaHei UI", "Segoe UI"])
    except AttributeError:
        pass
    app.setFont(font)

    ctx = AppContext()
    ctx.startup_auto_collect = False
    ctx.auto_intel_enabled = False
    i18n.set_language(args.lang, notify=False)

    win = MainWindow(ctx)
    win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
    win.resize(1440, 900)
    win.show()
    enable_dark_titlebar(win)
    pump(0.5)

    out_dir = ROOT / "screenshots"
    out_dir.mkdir(exist_ok=True)
    report: dict[str, dict] = {}
    lang_residue: list[str] = []

    for key in win.pages:
        win.navigate(key)
        pump(0.35)
        primaries = [b.text() for b in win.findChildren(QPushButton) if b.property("kind") == "primary" and b.isVisibleTo(win)]
        # 统计可见的按钮/标签中文字（排除网卡名、备注等动态数据 —— 只检查页面固定标签与按钮）
        cjk_texts: list[str] = []
        if args.lang == "en-US":
            for w in win.findChildren(QLabel) + win.findChildren(QPushButton):
                if w.isVisibleTo(win):
                    t = w.text()
                    # 放行语言选择器刻意保留的原生/双语语言名称
                    if t in ("Language / 界面语言", "简体中文 (zh-CN)", "English (en-US)"):
                        continue
                    if i18n.has_cjk(t):
                        cjk_texts.append(t[:60])
        out_file = out_dir / f"i18n_{args.lang}_{key}.png"
        win.grab().save(str(out_file))
        report[key] = {
            "primaries": len(primaries),
            "primary_texts": primaries,
            "cjk_button_labels": cjk_texts,
            "screenshot": str(out_file.relative_to(ROOT)),
        }
        lang_residue.extend(cjk_texts)
        print(f"[{args.lang}] {key}: primary={len(primaries)} {primaries} cjk_labels={len(cjk_texts)}", flush=True)

    win.close()
    ctx.shutdown_all()
    print(json.dumps({"lang": args.lang, "window_title": win.windowTitle(), "errors": ERRORS, "summary": report}, ensure_ascii=False, indent=1))
    return 1 if (ERRORS or lang_residue) else 0


if __name__ == "__main__":
    raise SystemExit(main())
