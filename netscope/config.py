from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from . import APP_NAME, __version__

APP_DATA_DIR = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming")) / APP_NAME
CACHE_DIR = APP_DATA_DIR / "cache"
HISTORY_DIR = APP_DATA_DIR / "history"
EXPORT_DIR = APP_DATA_DIR / "exports"
SETTINGS_FILE = APP_DATA_DIR / "settings.json"

DEFAULT_SETTINGS: dict[str, Any] = {
    "nmap_path": "",
    "refresh_interval_ms": 3000,
    "port_concurrency": 200,
    "port_timeout_ms": 650,
    "host_ping_timeout_ms": 700,
    "max_targets": 4096,
    "oui_ieee_csv": "",
    "history_limit": 50,
    "app_version": __version__,
    # 界面语言：zh-CN（简体中文，默认）或 en-US（English）；可在设置页运行时切换
    "language": "zh-CN",
}

_lock = threading.Lock()


def ensure_dirs() -> None:
    for directory in (APP_DATA_DIR, CACHE_DIR, HISTORY_DIR, EXPORT_DIR):
        directory.mkdir(parents=True, exist_ok=True)


def load_settings() -> dict[str, Any]:
    settings = dict(DEFAULT_SETTINGS)
    try:
        if SETTINGS_FILE.exists():
            data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                settings.update(data)
    except (OSError, json.JSONDecodeError):
        pass
    return settings


def save_settings(settings: dict[str, Any]) -> None:
    with _lock:
        try:
            ensure_dirs()
            tmp = SETTINGS_FILE.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(settings, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(SETTINGS_FILE)
        except OSError:
            pass
