from __future__ import annotations

import json
import sys
from pathlib import Path

from . import __version__
from .cli_catalog import check_cli_availability
from .inventory import SystemInventory
from .nmap_runner import PRESETS, NmapConfig, build_nmap_args
from .oui import OUIDatabase
from .utils import find_nmap, find_npcap_installer, get_npcap_info, is_admin, run_capture


def run_self_check(output_path: str = "") -> dict:
    errors: list[str] = []
    nmap = find_nmap()
    nmap_version = ""
    if not nmap:
        errors.append("未找到 nmap.exe")
    else:
        code, out, err = run_capture([nmap, "--version"], timeout=10)
        nmap_version = out.splitlines()[0] if out else ""
        if code != 0:
            errors.append(f"nmap --version 退出码异常：{code} {err[:120]}")

    npcap = get_npcap_info()
    inv = SystemInventory()
    ifaces = inv.get_interfaces()
    conns = inv.get_connections()
    summary = inv.connection_summary(conns)
    oui = OUIDatabase(nmap)
    oui_count = len(oui.db)

    preset_results: dict[str, bool] = {}
    for p in PRESETS:
        try:
            cfg = NmapConfig(target="192.0.2.10", preset=p.id)
            if p.id != "custom":
                from .nmap_runner import apply_preset

                cfg = apply_preset(p.id)
                cfg.target = "192.0.2.10"
            args = build_nmap_args(cfg, "dummy.xml")
            preset_results[p.id] = bool(args)
        except Exception as exc:
            preset_results[p.id] = False
            errors.append(f"预设 {p.id} 参数构建失败：{exc}")

    # UI 构造自检：在隐藏窗口中实例化完整主窗口及所有页面，捕获任何 ImportError/NameError/控件异常
    ui_check: dict = {"ok": False, "pages_constructed": [], "errors": []}
    if "--ui-check" not in ("disabled",):
        try:
            import traceback

            from PySide6.QtCore import Qt
            from PySide6.QtWidgets import QApplication

            app = QApplication.instance()
            if app is not None:
                ui_errors: list[str] = []
                prev_hook = sys.excepthook

                def _hook(et, ev, tb):
                    ui_errors.append("".join(traceback.format_exception(et, ev, tb)))

                sys.excepthook = _hook
                win = None
                ctx = None
                try:
                    from netscope.ui.state import AppContext
                    from netscope.ui.main_window import MainWindow, NAV_ITEMS
                    from netscope.ui.theme import apply_app_style

                    apply_app_style(app)
                    ctx = AppContext()
                    ctx.set_authorized(True)
                    ctx.startup_auto_collect = False  # 自检只验证页面构造，不触发后台磁盘导入任务
                    win = MainWindow(ctx)
                    win.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
                    win.resize(1280, 800)
                    win.show()
                    for key, *_ in NAV_ITEMS:
                        try:
                            win.navigate(key)
                            app.processEvents()
                            page = win.pages[key]
                            page.update()
                            ui_check["pages_constructed"].append(key)
                        except Exception:
                            ui_check["errors"].append(f"页面 {key} 异常：{traceback.format_exc(limit=4)}")
                    app.processEvents()
                    ui_check["errors"].extend(ui_errors)

                    # 多语言自检：分别在 zh-CN 与 en-US 下重建主窗口并逐页切换，确认两种语言均无构建/运行异常
                    # 注意：只改内存语言 + 重建界面，不写 settings.json，避免自检污染用户语言偏好
                    from netscope import i18n

                    ui_check["languages_checked"] = {}
                    orig_lang = i18n.get_language()
                    try:
                        for lang in ("zh-CN", "en-US"):
                            i18n.set_language(lang, notify=False)
                            win.rebuild_ui()
                            app.processEvents()
                            lang_pages: list[str] = []
                            lang_errs: list[str] = []
                            for key, *_ in NAV_ITEMS:
                                try:
                                    win.navigate(key)
                                    app.processEvents()
                                    page = win.pages[key]
                                    page.update()
                                    lang_pages.append(key)
                                except Exception:
                                    lang_errs.append(f"{lang} 页面 {key} 异常：{traceback.format_exc(limit=4)}")
                            app.processEvents()
                            ui_check["languages_checked"][lang] = {
                                "pages": len(lang_pages),
                                "ok": len(lang_pages) == len(NAV_ITEMS) and not lang_errs and not ui_errors,
                            }
                            ui_check["errors"].extend(lang_errs)
                    finally:
                        i18n.set_language(orig_lang, notify=False)

                    ui_check["errors"].extend(ui_errors)
                    lang_ok = all(v["ok"] for v in ui_check["languages_checked"].values())
                    ui_check["ok"] = len(ui_check["pages_constructed"]) == len(NAV_ITEMS) and not ui_check["errors"] and lang_ok
                except Exception:
                    ui_check["errors"].append(traceback.format_exc(limit=5))
                finally:
                    sys.excepthook = prev_hook
                    try:
                        if win is not None:
                            win.close()
                        if ctx is not None:
                            ctx.shutdown_all()
                    except Exception:
                        pass
                    app.processEvents()
        except Exception:
            import traceback

            ui_check["errors"].append(traceback.format_exc(limit=4))
    else:
        ui_check["ok"] = True

    ok = bool(nmap and ifaces and oui_count > 1000 and all(preset_results.values()) and ui_check["ok"])
    report = {
        "ok": ok,
        "ui_check": ui_check,
        "version": __version__,
        "frozen": bool(getattr(sys, "frozen", False)),
        "executable": sys.executable,
        "is_admin": is_admin(),
        "nmap_path": nmap,
        "nmap_version": nmap_version,
        "nmap_bundled_with_exe": bool(nmap and getattr(sys, "frozen", False) and Path(sys.executable).resolve().parent in Path(nmap).resolve().parents),
        "npcap": npcap,
        "npcap_installer": find_npcap_installer(),
        "interface_count": len(ifaces),
        "primary_interface": (lambda p: {"name": p.name, "ipv4": p.ipv4, "mac": p.mac, "gateway": p.gateway} if p else {})(inv.primary_interface(ifaces)),
        "connection_summary": {k: v for k, v in summary.items() if k != "top_processes"},
        "oui_prefix_count": oui_count,
        "presets_ok": preset_results,
        "cli_availability": check_cli_availability(nmap),
        "errors": errors,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(text, encoding="utf-8")
    if sys.stdout is not None:
        try:
            print(text)
        except Exception:
            pass
    return report
