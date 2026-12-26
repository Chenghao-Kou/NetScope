r"""NetScope 英文（en-US）译文词典汇总与加载器。

词典拆分为多个子模块便于维护（均为 `zh-CN 原文 → English` 的纯数据）：
- `i18n_en_pages.py`：主窗口、通用控件、状态/授权与 10 个业务页面的界面文案；
- `i18n_en_backend.py`：CLI 目录、Nmap 预设、OS 推断/基线审计规则、报告导出与情报汇总文案；
- `i18n_en_templates.py`：含 `{}` 占位符的动态模板与术语分段表（用于 f-string 拼接文本）。

`reload(force)` 合并以上模块到 `TRANSLATIONS / TEMPLATES / SEGMENTS`，由 `netscope.i18n` 调用。
新增中文文案时，在对应子模块中补充一条英文译文即可；未收录的中文在英文界面按原文显示（安全回退）。
"""

from __future__ import annotations

TRANSLATIONS: dict[str, str] = {}
TEMPLATES: dict[str, str] = {}
SEGMENTS: dict[str, str] = {}
_loaded = False


def reload(force: bool = False) -> None:
    """合并各子模块词典（幂等；force=True 时强制重建，供测试/热更新使用）。"""

    global _loaded
    if _loaded and not force:
        return
    TRANSLATIONS.clear()
    TEMPLATES.clear()
    SEGMENTS.clear()

    from . import i18n_en_backend, i18n_en_core, i18n_en_extra, i18n_en_pages, i18n_en_templates

    # 顺序：templates → backend → core → pages → extra（extra 最后合并，优先级最高）
    for mod in (i18n_en_templates, i18n_en_backend, i18n_en_core, i18n_en_pages, i18n_en_extra):
        TEMPLATES.update(getattr(mod, "TEMPLATES", {}) or {})
        SEGMENTS.update(getattr(mod, "SEGMENTS", {}) or {})
        TRANSLATIONS.update(getattr(mod, "TRANSLATIONS", {}) or {})
    _loaded = True
