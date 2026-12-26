"""多语言（zh-CN / en-US）回归与一致性测试。

覆盖：
1. i18n 核心层：语言代码归一化、优先级（--lang > 环境变量 > settings > 系统默认）、监听器通知；
2. 词典质量：非空中文绝不译成空串、整句与模板翻译正确、模板参数占位符数量一致；
3. Qt 显示边界层：控件文本在 en-US 下翻译、zh-CN 下保持原文；业务逻辑通过 original_text 读回中文原值；
4. 运行时语言切换：ctx.set_language 触发 MainWindow 重建全部页面，中英文导航文本正确且可切回；
5. 功能等价性：同一组业务参数在 zh-CN 与 en-US 下构造的 Nmap/CLI 命令参数完全一致。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from PySide6.QtWidgets import QApplication, QComboBox, QLabel  # noqa: E402

from netscope import i18n  # noqa: E402
from netscope.cli_catalog import build_cli_command  # noqa: E402
from netscope.nmap_runner import NmapConfig, apply_preset, build_nmap_args  # noqa: E402
from netscope.ui import i18n_qt  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    i18n.prepare_translations(force=True)
    i18n_qt.install_qt_translator()
    app = QApplication.instance() or QApplication(sys.argv[:1])
    yield app
    # 模块测试结束后恢复默认中文，避免影响其它测试模块
    i18n.set_language(i18n.LANG_ZH, notify=False)


@pytest.fixture(autouse=True)
def _restore_language():
    orig = i18n.get_language()
    yield
    i18n.set_language(orig, notify=False)


# ---------------------------------------------------------------------------
# 1. 核心层
# ---------------------------------------------------------------------------

def test_normalize_language_aliases():
    assert i18n.normalize_language("zh_CN") == i18n.LANG_ZH
    assert i18n.normalize_language("zh") == i18n.LANG_ZH
    assert i18n.normalize_language("en") == i18n.LANG_EN
    assert i18n.normalize_language("en_US") == i18n.LANG_EN
    assert i18n.normalize_language(None) in (i18n.LANG_ZH, i18n.LANG_EN)


def test_language_priority_argv_env_settings(monkeypatch):
    monkeypatch.delenv("NETSCOPE_LANG", raising=False)
    monkeypatch.setattr(sys, "argv", ["NetScope.exe", "--lang", "en-US"])
    assert i18n.detect_startup_language("zh-CN") == i18n.LANG_EN

    monkeypatch.setattr(sys, "argv", ["NetScope.exe", "--lang=en-US"])
    assert i18n.detect_startup_language("zh-CN") == i18n.LANG_EN

    monkeypatch.setattr(sys, "argv", ["NetScope.exe"])
    monkeypatch.setenv("NETSCOPE_LANG", "en-US")
    assert i18n.detect_startup_language("zh-CN") == i18n.LANG_EN

    monkeypatch.delenv("NETSCOPE_LANG", raising=False)
    assert i18n.detect_startup_language("zh-CN") == i18n.LANG_ZH
    assert i18n.detect_startup_language("") == i18n.system_default_language()


def test_language_listener_notification():
    seen: list[str] = []
    i18n.add_language_listener(seen.append)
    try:
        i18n.set_language("en-US", notify=True)
        assert seen == [i18n.LANG_EN]
        i18n.set_language(i18n.LANG_ZH, notify=True)
        assert seen == [i18n.LANG_EN, i18n.LANG_ZH]
    finally:
        i18n.remove_language_listener(seen.append)


# ---------------------------------------------------------------------------
# 2. 词典质量
# ---------------------------------------------------------------------------

def test_no_empty_translations_and_templates_match():
    i18n.prepare_translations(force=True)
    assert len(i18n.TRANSLATIONS) >= 1500, "英文词典整句数量异常，疑似未加载"
    assert len(i18n.TEMPLATES) >= 450, "英文模板数量异常，疑似被子模块重复赋值覆盖或漏合"
    for zh, en in i18n.TRANSLATIONS.items():
        assert zh.strip(), "词典存在空 key"
        assert str(en).strip(), f"词典存在空译文（危险，会抹掉界面文字）: {zh!r}"
        assert " & " not in en, f"英文译文含 Qt 助记符 '&'，界面会吃掉 & 并留下下划线: {zh!r} -> {en!r}"
    for zh, en in i18n.TEMPLATES.items():
        assert str(en).strip(), f"模板存在空译文: {zh!r}"
        assert zh.count("{}") == en.count("{}"), f"模板占位符数量不一致: {zh!r} -> {en!r}"


def test_tr_behavior_both_languages():
    i18n.set_language(i18n.LANG_ZH, notify=False)
    assert i18n.tr("未命名设备") == "未命名设备"
    assert i18n.tr("界面语言：") == "界面语言："

    i18n.set_language(i18n.LANG_EN, notify=False)
    assert i18n.tr("未命名设备") == "Unnamed device"
    assert i18n.tr("界面语言：") == "Language:"
    # 动态模板翻译
    assert i18n.tr("显示 12 个端口记录") == "Showing 12 port records"
    assert i18n.tr("已导出：C:/report.html") == "Exported: C:/report.html"
    # 非中文文本原样返回
    assert i18n.tr("Nmap 7.98") == "Nmap 7.98"


# ---------------------------------------------------------------------------
# 3. Qt 显示边界翻译
# ---------------------------------------------------------------------------

def test_qt_boundary_translation_and_original_text(qapp):
    i18n.set_language(i18n.LANG_EN, notify=False)
    lbl = QLabel("未命名设备")
    assert lbl.text() == "Unnamed device", f"QLabel 未翻译: {lbl.text()!r}"

    combo = QComboBox()
    combo.addItem("全部协议", "all")
    combo.addItem("Windows 设备", "win")
    assert combo.itemText(0) != "全部协议", "英文模式下拉项未翻译"
    assert i18n_qt.original_text(combo) == "全部协议"
    # 逻辑代码按中文原文 setCurrentText 也能正确选中（回退按 ZH_ROLE 匹配）
    combo.setCurrentText("Windows 设备")
    assert i18n_qt.original_text(combo) == "Windows 设备"
    assert combo.currentData() == "win"

    # 多行详情文本：setPlainText 自动逐行翻译
    from PySide6.QtWidgets import QPlainTextEdit

    view = QPlainTextEdit()
    view.setPlainText("【判定证据明细】\n当前系统名称：Windows")
    assert "当前系统名称" not in view.toPlainText(), f"多行详情未按行翻译: {view.toPlainText()!r}"

    i18n.set_language(i18n.LANG_ZH, notify=False)
    lbl2 = QLabel("未命名设备")
    assert lbl2.text() == "未命名设备"
    combo2 = QComboBox()
    combo2.addItem("全部协议", "all")
    assert combo2.currentText() == "全部协议"
    view_zh = QPlainTextEdit()
    view_zh.setPlainText("【判定证据明细】")
    assert view_zh.toPlainText() == "【判定证据明细】"


# ---------------------------------------------------------------------------
# 4. 运行时切换与 MainWindow 重建
# ---------------------------------------------------------------------------

def test_runtime_language_switch_rebuilds_ui(qapp, monkeypatch):
    from netscope.ui.main_window import MainWindow, NAV_ITEMS
    from netscope.ui.state import AppContext

    monkeypatch.delenv("NETSCOPE_LANG", raising=False)
    i18n.set_language(i18n.LANG_ZH, notify=False)

    ctx = AppContext()
    # 测试中绝不写真实 settings.json
    monkeypatch.setattr(ctx, "persist_settings_async", lambda: None)
    ctx.startup_auto_collect = False
    ctx.auto_intel_enabled = False
    ctx.settings["language"] = i18n.LANG_ZH
    i18n.set_language(i18n.LANG_ZH, notify=False)

    win = MainWindow(ctx)
    win.setAttribute(i18n_qt.Qt.WidgetAttribute.WA_DontShowOnScreen, True)  # type: ignore[attr-defined]
    try:
        zh_nav = {k: btn.text() for k, btn in win.nav_buttons.items()}
        assert len(win.pages) == len(NAV_ITEMS)
        old_pages = dict(win.pages)

        ctx.set_language("en-US")
        qapp.processEvents()

        assert i18n.get_language() == i18n.LANG_EN
        assert ctx.settings["language"] == "en-US"
        assert len(win.pages) == len(NAV_ITEMS)
        # 页面实例全部重建
        for key in win.pages:
            assert win.pages[key] is not old_pages[key]
        for key, btn in win.nav_buttons.items():
            assert not i18n.has_cjk(btn.text()), f"英文导航残留中文: {key} -> {btn.text()!r}"
        assert not i18n.has_cjk(win.windowTitle()), f"英文窗口标题残留中文: {win.windowTitle()!r}"
        assert set(zh_nav) == set(win.nav_buttons)

        # 再切回中文
        ctx.set_language("zh-CN")
        qapp.processEvents()
        assert {k: btn.text() for k, btn in win.nav_buttons.items()} == zh_nav
    finally:
        ctx.language_changed.disconnect(win._on_language_changed)
        win.close()
        ctx.shutdown_all()
        qapp.processEvents()


# ---------------------------------------------------------------------------
# 5. 业务逻辑等价性（切换语言不改变扫描参数）
# ---------------------------------------------------------------------------

def test_scan_commands_identical_across_languages(qapp):
    cfg = NmapConfig(target="192.0.2.10")
    i18n.set_language(i18n.LANG_ZH, notify=False)
    zh_nmap = build_nmap_args(cfg, "out.xml")
    zh_cli = build_cli_command("ping", {"target": "192.0.2.10"}, "nmap.exe")

    i18n.set_language(i18n.LANG_EN, notify=False)
    en_nmap = build_nmap_args(cfg, "out.xml")
    en_cli = build_cli_command("ping", {"target": "192.0.2.10"}, "nmap.exe")

    assert zh_nmap == en_nmap
    assert list(zh_cli.args) == list(en_cli.args)
