"""UI 规范回归测试（DEVELOPMENT.md 第 7 章硬约束的自动化守护）。

运行方式：PYTHONPATH=. .venv/Scripts/python.exe -X utf8 -m pytest tests/test_ui_rules.py -v
说明：使用 offscreen QPA 验证结构与控件逻辑（字体渲染审查由 tools/ui_visual_review.py 负责）；
      情报池指向 pytest tmp_path，不读写用户真实的 %APPDATA%\\NetScope 数据。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QCheckBox, QPushButton

from netscope.intel import IntelEngine
from netscope.ui.main_window import MainWindow, NAV_GROUPS, NAV_ITEMS
from netscope.ui.state import AppContext
from netscope.ui.widgets import CollapsibleSection, DataTable, EngineCard, make_check
from netscope.ui.theme import apply_app_style


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication(sys.argv[:1])
    apply_app_style(app)
    return app


def _visible_primary_buttons(root) -> list[str]:
    return [
        b.text()
        for b in root.findChildren(QPushButton)
        if b.property("kind") == "primary" and b.isVisibleTo(root)
    ]


def test_all_pages_follow_single_primary_and_grouped_nav(qapp, tmp_path) -> None:
    """每个页面可见的 primary 主按钮不得超过 1 个；侧栏分组覆盖全部 10 页且唯一。"""

    ctx = AppContext()
    ctx.startup_auto_collect = False
    ctx.set_authorized(True)
    # 隔离情报存储目录，避免测试触碰真实用户数据
    ctx.intel = IntelEngine(oui=ctx.oui, inventory=ctx.inventory, storage_dir=tmp_path / "intel")
    win = MainWindow(ctx)
    win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
    win.resize(1440, 900)
    win.show()
    qapp.processEvents()

    expected_primary = {
        "dashboard": 1,
        "intel": 1,
        "hosts": 1,
        "device": 1,
        "connections": 0,
        "ports": 1,
        "vuln": 1,
        "nmap": 1,
        "cli": 1,
        "settings": 0,
    }
    for key, *_ in NAV_ITEMS:
        win.navigate(key)
        qapp.processEvents()
        primaries = _visible_primary_buttons(win)
        assert len(primaries) <= 1, f"页面 {key} 出现多个高亮主按钮：{primaries}"
        assert len(primaries) == expected_primary[key], f"页面 {key} 主按钮数量异常：{primaries}"

    grouped_keys = [k for _title, keys in NAV_GROUPS for k in keys]
    assert sorted(grouped_keys) == sorted(k for k, *_ in NAV_ITEMS)
    assert len(win.nav_group_labels) == len(NAV_GROUPS)
    # 顶栏承担唯一页面标题，切换页面时同步更新
    assert win.header_title.text() == win.pages["settings"].page_title

    win.close()
    ctx.intel.flush()


def test_collapsible_section_default_collapsed_and_summary() -> None:
    sec = CollapsibleSection("高级参数", summary="默认策略摘要", expanded=False)
    w = QCheckBox("内部选项")
    sec.add_widget(w)
    assert not sec.is_expanded()
    assert not sec.content.isVisibleTo(sec)
    sec.toggle()
    assert sec.is_expanded()
    sec.set_summary("新摘要")
    assert sec.summary_label.text() == "新摘要"


def test_engine_card_sync_and_tuple_contract() -> None:
    """引擎一体卡必须同步勾选态外观属性，并保持 (card, pill, bar, msg) 四元组解包契约。"""

    cb = make_check("Nuclei", True)
    card = EngineCard(cb, "Nuclei", "智能模板匹配")
    assert card.property("checked") == "true"
    cb.setChecked(False)
    assert card.property("checked") == "false"
    cb.setChecked(True)
    assert card.property("checked") == "true"

    box, pill, bar, msg = (card, card.status_pill, card.progress_bar, card.msg_label)
    pill.set_tone("info", "运行中")
    bar.setValue(42)
    msg.setText("50% done")
    assert box is card and pill.text() == "运行中" and bar.value() == 42 and msg.text() == "50% done"


def test_datatable_sorting_no_recursion_and_selection_kept() -> None:
    """NumericItem 不得调用 super().__lt__（防 C 栈溢出），刷新表格时选中行按业务 key 保持。"""

    t = DataTable(["名称", "数值", "IP"], multi=True)
    t.set_rows([("alpha", 10, ("10.0.0.2", "4:10.0.0.2")), ("beta", 2, ("10.0.0.1", "4:10.0.0.1"))])
    t.sortItems(1, Qt.SortOrder.AscendingOrder)
    assert t.item(0, 0).text() == "beta"
    assert t.item(1, 0).text() == "alpha"
    # 选中 beta 后重排数据再刷新，选中应仍在 beta 所在行
    t.selectRow(0)
    t.set_rows([("beta", 2, ("10.0.0.1", "4:10.0.0.1")), ("alpha", 10, ("10.0.0.2", "4:10.0.0.2"))], preserve_selection_col=0)
    selected_rows = t.selected_row_indices()
    assert len(selected_rows) == 1
    assert t.item(selected_rows[0], 0).text() == "beta"
