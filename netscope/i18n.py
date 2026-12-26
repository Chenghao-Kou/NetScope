r"""轻量级多语言（i18n）核心：zh-CN（简体中文）与 en-US（English）运行时切换。

设计（v1.3.0）：
1. **源码保留中文为源语言（zh-CN）**：不逐处改写业务代码里的字符串，避免影响模块间接口与既有测试；
   英文通过 `netscope.ui.i18n_qt` 的“控件显示边界翻译层”在文本进入界面时统一转换。
2. **三层查找 `tr(text)`**（仅 en-US 生效；zh-CN 直接原样返回）：
   - 第 1 层 整句词典 `TRANSLATIONS`：人工校对，优先级最高；
   - 第 2 层 模板词典 `TEMPLATES`：含 `{}` 占位符的中文模板编译为正则做整句匹配，捕获片段递归翻译后填入；
   - 第 3 层 分段术语 `SEGMENTS`：最长匹配优先，兜底替换动态拼接文本里没命中模板的常见中文术语；
   - 仍未翻译的剩余中文（通常为用户数据/主机名/原始报错）保留原文，不丢信息。
3. **标点归一**：英文译文里的中文全角标点自动转半角英文标点。
4. **语言切换**：`set_language(code)` 通知监听器；界面层据此重建页面（见 `MainWindow.apply_language`）。
5. 启动语言优先级：`--lang xx` > 环境变量 `NETSCOPE_LANG` > `settings.json` 的 `language` > zh-CN。
"""

from __future__ import annotations

import os
import re
import sys
import threading
from collections.abc import Callable

LANG_ZH = "zh-CN"
LANG_EN = "en-US"
SUPPORTED_LANGUAGES = (LANG_ZH, LANG_EN)
LANGUAGE_NAMES = {LANG_ZH: "简体中文 (zh-CN)", LANG_EN: "English (en-US)"}

_current = LANG_ZH
_lock = threading.RLock()
_listeners: list[Callable[[str], None]] = []

CJK_RE = re.compile(r"[\u4e00-\u9fff]")

TRANSLATIONS: dict[str, str] = {}
TEMPLATES: dict[str, str] = {}
SEGMENTS: dict[str, str] = {}
_TEMPLATE_PATTERNS: list[tuple[re.Pattern[str], str]] = []
_SEG_PATTERN: re.Pattern[str] | None = None
_loaded = False

# 中文全角标点 -> 英文半角
_FW = str.maketrans({"（": " (", "）": ") ", "，": ", ", "。": ". ", "：": ": ", "；": "; ", "【": "[", "】": "]", "“": '"', "”": '"', "‘": "'", "’": "'", "、": ", ", "！": "! ", "？": "? "})
_FW_CHARS = set("（），。：；【】“”‘’、！？")


# ---------------------------------------------------------------------------
# 语言状态管理
# ---------------------------------------------------------------------------

def normalize_language(lang: str | None) -> str:
    """把传入的语言标识归一化为受支持代码（zh-CN 或 en-US，缺省与未知值回退 zh-CN）。"""

    if not lang:
        return LANG_ZH
    low = str(lang).strip().lower().replace("_", "-")
    if low.startswith("en"):
        return LANG_EN
    return LANG_ZH


def get_language() -> str:
    return _current


def is_english() -> bool:
    return _current == LANG_EN


def add_language_listener(cb: Callable[[str], None]) -> None:
    with _lock:
        if cb not in _listeners:
            _listeners.append(cb)


def remove_language_listener(cb: Callable[[str], None]) -> None:
    with _lock:
        if cb in _listeners:
            _listeners.remove(cb)


def set_language(lang: str | None, notify: bool = True) -> str:
    """切换当前语言；语言实际变化且 notify=True 时通知所有监听器。返回归一化后的语言代码。"""

    global _current
    code = normalize_language(lang)
    changed = code != _current
    with _lock:
        _current = code
        listeners = list(_listeners) if (notify and changed) else []
    for cb in listeners:
        try:
            cb(code)
        except Exception:
            pass
    return code


def system_default_language() -> str:
    """按操作系统用户界面语言推断默认语言：中文界面 → zh-CN，其它语言 → en-US（失败回退 zh-CN）。"""

    try:
        import ctypes

        lcid = ctypes.windll.kernel32.GetUserDefaultUILanguage()  # type: ignore[attr-defined]
        # 0x0804 简体、0x0404 繁体、0x0C04 香港、0x1404 澳门、0x1004 新加坡
        if lcid in (0x0804, 0x0404, 0x0C04, 0x1404, 0x1004):
            return LANG_ZH
        if lcid:
            return LANG_EN
    except Exception:
        pass
    try:
        import locale

        loc = (locale.getdefaultlocale()[0] or "").lower()
        if loc.startswith("zh"):
            return LANG_ZH
        if loc:
            return LANG_EN
    except Exception:
        pass
    return LANG_ZH


def detect_startup_language(settings_lang: str | None = None) -> str:
    """确定启动语言：命令行 --lang > 环境变量 NETSCOPE_LANG > settings.json > 系统区域默认。"""

    argv = list(sys.argv)
    for idx, arg in enumerate(argv):
        if arg == "--lang" and idx + 1 < len(argv):
            return normalize_language(argv[idx + 1])
        if arg.startswith("--lang="):
            return normalize_language(arg.split("=", 1)[1])
    env = os.environ.get("NETSCOPE_LANG", "").strip()
    if env:
        return normalize_language(env)
    if settings_lang:
        return normalize_language(settings_lang)
    return system_default_language()


def language_display_name(code: str | None = None) -> str:
    return LANGUAGE_NAMES.get(normalize_language(code or _current), LANG_ZH)


# ---------------------------------------------------------------------------
# 词典加载与编译
# ---------------------------------------------------------------------------

def prepare_translations(force: bool = False) -> None:
    """加载并编译英文词典（整句 / 模板正则 / 分段词表）。幂等，可重复调用。"""

    global TRANSLATIONS, TEMPLATES, SEGMENTS, _TEMPLATE_PATTERNS, _SEG_PATTERN, _loaded
    if _loaded and not force:
        return
    try:
        from . import i18n_en

        i18n_en.reload(force=force)
        TRANSLATIONS = dict(i18n_en.TRANSLATIONS)
        TEMPLATES = dict(i18n_en.TEMPLATES)
        SEGMENTS = dict(i18n_en.SEGMENTS)
    except Exception:
        TRANSLATIONS, TEMPLATES, SEGMENTS = {}, {}, {}

    # Qt 控件文本里的英文 "&" 是快捷键助记符：QLabel/QPushButton/QTabWidget 会把 "&" 隐藏并给后一个字符加下划线，
    # 导致 "Settings & Diagnostics" 显示为 "Settings _Diagnostics"。统一把 " & " 改为 " / "（不影响 HTML 的 &nbsp;）。
    for _d in (TRANSLATIONS, TEMPLATES, SEGMENTS):
        for _k, _v in list(_d.items()):
            if isinstance(_v, str) and " & " in _v:
                _d[_k] = _v.replace(" & ", " / ")

    patterns: list[tuple[re.Pattern[str], str]] = []
    for tpl, out in TEMPLATES.items():
        if "{}" not in tpl:
            continue
        parts = tpl.split("{}")
        # 用可空惰性捕获 (.*?)：模板里相邻的 `{}{}` 必须允许前一个片段为空，
        # 否则“{}  ·  {}{}  (端口 …)”会把“未命名”拆成“未”+“命名”两个片段而漏翻。
        regex = "^" + "(.*?)".join(re.escape(p) for p in parts) + "$"
        try:
            patterns.append((re.compile(regex, re.DOTALL), out))
        except re.error:
            continue
    # 字面量更长的模板更具体，优先匹配，减少误伤
    patterns.sort(key=lambda pair: -len(pair[0].pattern))
    _TEMPLATE_PATTERNS = patterns

    seg_keys = sorted(SEGMENTS.keys(), key=len, reverse=True)
    _SEG_PATTERN = re.compile("|".join(re.escape(k) for k in seg_keys)) if seg_keys else None
    _loaded = True


def _normalize_en_punct(text: str) -> str:
    """把英文译文里残留的中文全角标点转为半角并压缩多余空格。"""

    if not any(ch in _FW_CHARS for ch in text):
        return text
    stripped = text.strip()
    out = text.translate(_FW)
    out = re.sub(r"[ \t]{2,}", " ", out)
    return out.strip() if stripped == text else out


def _lookup_exact(text: str) -> str | None:
    hit = TRANSLATIONS.get(text)
    if hit is not None:
        return hit
    stripped = text.strip()
    if stripped and stripped != text:
        hit = TRANSLATIONS.get(stripped)
        if hit is not None:
            lead = text[: len(text) - len(text.lstrip())]
            trail = text[len(text.rstrip()) :]
            return lead + hit + trail
    return None


def _lookup_template(text: str) -> str | None:
    """整句模板匹配：模板中 `{}` 依次捕获非空片段，片段递归翻译后填入英文模板。"""

    for pattern, out in _TEMPLATE_PATTERNS:
        m = pattern.match(text)
        if not m:
            continue
        groups = [tr(g) for g in m.groups()]
        try:
            return out.format(*groups)
        except (IndexError, KeyError, ValueError):
            continue
    return None


def _segment_translate(text: str) -> str:
    if _SEG_PATTERN is None or not SEGMENTS:
        return text
    return _SEG_PATTERN.sub(lambda m: SEGMENTS.get(m.group(0), m.group(0)), text)


def tr(text: str, *args: object, **kwargs: object) -> str:
    """翻译一段文本。

    - zh-CN：原样返回（给了参数则按 `{}` 格式化）；
    - en-US：整句词典 → 模板正则 → 分段术语；无法覆盖时保留原文；最后归一全角标点。
    """

    if not isinstance(text, str):
        return text
    if _current != LANG_EN:
        if args or kwargs:
            try:
                return text.format(*args, **kwargs)
            except (IndexError, KeyError, ValueError):
                return text
        return text
    if not text or not CJK_RE.search(text):
        return text

    result = _lookup_exact(text)
    # 模板正则编译带 re.DOTALL，本身含 \n 的多行模板也必须先参与整句匹配
    if result is None:
        result = _lookup_template(text)
    if result is None and "\n" in text:
        # 多行文本（详情面板、证据链、报告预览等）逐行递归翻译，空行原样保留
        result = "\n".join(tr(line) if line.strip() else line for line in text.split("\n"))
    if result is None:
        result = _segment_translate(text)
        # 编号列表回退（如 "1. 资产汇聚概况：…"）：去掉 "1. " 前缀再匹配模板/词典，命中则保留原序号
        m_num = re.match(r"^(\s*\d+\.\s+)(.+)$", text, re.DOTALL)
        if m_num:
            body_tr = tr(m_num.group(2))
            if body_tr != m_num.group(2):
                result = m_num.group(1) + body_tr
    result = _normalize_en_punct(result)
    if args or kwargs:
        try:
            result = result.format(*args, **kwargs)
        except (IndexError, KeyError, ValueError):
            pass
    return result


def translate(text: str) -> str:
    """`tr` 的别名（界面层/自绘文本统一入口）。"""

    return tr(text)


def has_cjk(text: str) -> bool:
    return bool(text) and bool(CJK_RE.search(text))


prepare_translations()
