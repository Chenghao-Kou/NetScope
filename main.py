from __future__ import annotations

import argparse
import sys
from pathlib import Path

# 保证从任意工作目录启动源码脚本时都能导入 netscope 包
ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> int:
    parser = argparse.ArgumentParser(description="NetScope 网络分析工作台 / Network Analysis Workbench")
    parser.add_argument("--self-check", nargs="?", const="", default=None, metavar="JSON_PATH", help="执行环境与参数自检并退出，可选输出 JSON 文件")
    parser.add_argument("--lang", choices=["zh-CN", "en-US"], default=None, help="临时指定界面语言（zh-CN 或 en-US），优先级高于 settings.json")
    args, qt_args = parser.parse_known_args(sys.argv[1:])

    # 把 --lang 提前注入环境变量：保证 AppContext 在构造函数里读取到统一的启动语言
    if args.lang:
        import os

        os.environ["NETSCOPE_LANG"] = args.lang

    if args.self_check is not None:
        # --self-check 同时构造全部 UI 页面（隐藏窗口方式），因此创建 QApplication 并兜底捕获异常
        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance() or QApplication([sys.argv[0]])
        _ = app, Qt
        from netscope import i18n
        from netscope.ui.i18n_qt import install_qt_translator

        i18n.prepare_translations()
        install_qt_translator()
        if args.lang:
            i18n.set_language(args.lang, notify=False)
        from netscope.selfcheck import run_self_check

        report = run_self_check(args.self_check)
        return 0 if report.get("ok") else 1

    from PySide6.QtCore import Qt
    from PySide6.QtGui import QFont
    from PySide6.QtWidgets import QApplication

    QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication([sys.argv[0], *qt_args])
    app.setApplicationName("NetScope")
    app.setOrganizationName("NetScope")

    # 多语言（zh-CN / en-US）：安装 Qt 显示边界翻译层（在任何控件创建前），并确定启动语言
    from netscope import i18n
    from netscope.ui.i18n_qt import install_qt_translator

    install_qt_translator()
    i18n.prepare_translations()

    from netscope.ui.theme import apply_app_style, enable_dark_titlebar
    from netscope.ui.icons import app_icon
    from netscope.ui.state import AppContext
    from netscope.ui.main_window import MainWindow

    apply_app_style(app)
    ctx = AppContext()
    # 英文界面优先 Segoe UI，中文回退 Microsoft YaHei UI（兼容未预装中文字体的英文 Windows）
    font = QFont("Segoe UI", 9) if i18n.is_english() else QFont("Microsoft YaHei UI", 9)
    try:
        font.setFamilies(["Segoe UI", "Microsoft YaHei UI"] if i18n.is_english() else ["Microsoft YaHei UI", "Segoe UI"])
    except AttributeError:
        pass
    app.setFont(font)
    ctx = AppContext()
    win = MainWindow(ctx)
    win.setWindowIcon(app_icon())
    win.show()
    enable_dark_titlebar(win)
    code = app.exec()
    ctx.shutdown_all()
    return int(code)


if __name__ == "__main__":
    raise SystemExit(main())
