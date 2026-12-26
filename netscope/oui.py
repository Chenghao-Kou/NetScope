from __future__ import annotations

import csv
import io
import threading
import urllib.request
from pathlib import Path

from .config import CACHE_DIR, ensure_dirs
from .utils import is_locally_administered_mac, normalize_mac

IEEE_OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

FALLBACK_OUI: dict[str, str] = {
    "00155D": "Microsoft (Hyper-V)",
    "000C29": "VMware, Inc.",
    "005056": "VMware, Inc.",
    "001C42": "Parallels, Inc.",
    "525400": "QEMU/KVM (Virtio)",
    "0242AC": "Docker (本地分配)",
    "B827EB": "Raspberry Pi Foundation",
    "DCA632": "Raspberry Pi Trading Ltd",
}


class OUIDatabase:
    """Offline-first OUI lookup: Nmap prefixes + optional official IEEE CSV cache."""

    def __init__(self, nmap_path: str = "") -> None:
        self.nmap_path = nmap_path
        self._db: dict[str, str] | None = None
        self._lock = threading.Lock()

    def _load(self) -> dict[str, str]:
        db = dict(FALLBACK_OUI)
        prefix_file: Path | None = None
        if self.nmap_path:
            candidate = Path(self.nmap_path).resolve().parent / "nmap-mac-prefixes"
            if candidate.is_file():
                prefix_file = candidate
        if prefix_file is None:
            for candidate in (
                Path(r"C:\Program Files (x86)\Nmap\nmap-mac-prefixes"),
                Path(r"C:\Program Files\Nmap\nmap-mac-prefixes"),
            ):
                if candidate.is_file():
                    prefix_file = candidate
                    break
        if prefix_file is not None:
            try:
                for line in prefix_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 6:
                        db[parts[0].upper()] = parts[1].strip()
            except OSError:
                pass

        csv_path = CACHE_DIR / "ieee-oui.csv"
        if csv_path.is_file():
            try:
                with csv_path.open("r", encoding="utf-8-sig", errors="ignore", newline="") as fh:
                    reader = csv.DictReader(fh)
                    for row in reader:
                        raw = (row.get("Registry") or "").strip().upper()
                        prefix = (row.get("Assignment") or "").strip().upper()
                        vendor = (row.get("Organization Name") or "").strip()
                        if raw == "MA-L" and len(prefix) == 6 and vendor:
                            db[prefix] = vendor
            except OSError:
                pass
        return db

    @property
    def db(self) -> dict[str, str]:
        with self._lock:
            if self._db is None:
                self._db = self._load()
            return self._db

    def reload(self) -> None:
        with self._lock:
            self._db = self._load()

    def lookup(self, mac: str) -> str:
        norm = normalize_mac(mac)
        if not norm:
            return ""
        key = norm.replace(":", "")[:6]
        return self.db.get(key, "")

    def label(self, mac: str) -> str:
        vendor = self.lookup(mac)
        if vendor:
            return vendor
        if mac and is_locally_administered_mac(mac):
            return "本地管理/随机 MAC"
        return "未知厂商" if mac else ""

    def source_info(self) -> tuple[int, bool]:
        ieee_path = CACHE_DIR / "ieee-oui.csv"
        return len(self.db), ieee_path.is_file()

    def update_from_ieee(self, timeout: int = 45, progress_cb=None) -> int:
        ensure_dirs()
        url = IEEE_OUI_URL
        req = urllib.request.Request(url, headers={"User-Agent": "NetScope/1.0 (network admin tool)"})
        if progress_cb:
            progress_cb(5, f"正在从 IEEE 官方下载 OUI 数据库：{url}")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            chunks: list[bytes] = []
            total = 0
            while True:
                block = resp.read(256 * 1024)
                if not block:
                    break
                chunks.append(block)
                total += len(block)
                if progress_cb:
                    pct = min(80, int(total / (4 * 1024 * 1024) * 70) + 5)
                    progress_cb(pct, f"已下载 {total / 1024 / 1024:.1f} MB...")
        data = b"".join(chunks)
        text = data.decode("utf-8-sig", errors="replace")
        reader = csv.DictReader(io.StringIO(text))
        count = 0
        for row in reader:
            if (row.get("Registry") or "").strip().upper() == "MA-L":
                count += 1
        if count < 1000:
            raise RuntimeError(f"下载的数据格式异常（仅解析到 {count} 条 MA-L 记录），未写入缓存。")
        tmp = CACHE_DIR / "ieee-oui.csv.tmp"
        tmp.write_bytes(data)
        tmp.replace(CACHE_DIR / "ieee-oui.csv")
        self.reload()
        if progress_cb:
            progress_cb(100, f"更新完成：已合并 {count} 条 IEEE MA-L 前缀。")
        return count
