"""tools_manager（第三方工具检测 + 独立更新）单元测试。

全部使用临时目录与伪造/替身函数，不发真实外网请求，也不触碰用户真实 %APPDATA% 工具目录。
覆盖：
1. 版本号解析与比较；
2. 第三方工具声明（非作者编写、许可信息：Nmap NPSL / Nuclei MIT / fscan MIT / Npcap 不再分发）；
3. 本地工具检测（来源分类 shipped/appdata/user/system/missing）；
4. 更新流程：mock 官方 Release + 校验和，验证合法签名下载能完成升级安装、校验和不符必须拒绝安装且不覆盖旧文件；
5. Nmap 不支持一键更新（返回提示）。
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path

import pytest

from netscope import tools_manager as tm


# ---------------------------------------------------------------------------
# 1. 版本号
# ---------------------------------------------------------------------------

def test_parse_version_and_compare() -> None:
    assert tm.parse_version_text("Nmap version 7.98 ( https://nmap.org )") == "7.98.0"
    assert tm.parse_version_text("[INF] Nuclei Engine Version: v3.11.1") == "3.11.1"
    assert tm.parse_version_text("Fscan 2.2.4 (a4be259 2026-12-18)") == "2.2.4"
    assert tm.parse_version_text("v10.5.4") == "10.5.4"
    assert tm.parse_version_text("no version here") == ""
    assert tm.is_newer("3.11.2", "3.11.1") is True
    assert tm.is_newer("3.11.1", "3.11.1") is False
    assert tm.is_newer("2.2.10", "2.2.9") is True
    assert tm.is_newer("", "1.0.0") is False


# ---------------------------------------------------------------------------
# 2. 第三方工具声明
# ---------------------------------------------------------------------------

def test_third_party_notices_and_licenses() -> None:
    for key in ("nmap", "nuclei", "fscan", "npcap"):
        info = tm.TOOL_NOTICES[key]
        assert info["third_party"] == "1"
        assert "not" in info["note_en"].lower() or "NOT" in info["note_en"] or "not written" in info["note_en"].lower()
        assert ("nmap" in info["author"].lower()) if key == "nmap" else True
    assert "NPSL" in tm.TOOL_NOTICES["nmap"]["license"]
    assert "MIT" in tm.TOOL_NOTICES["nuclei"]["license"]
    assert "MIT" in tm.TOOL_NOTICES["fscan"]["license"]
    # Npcap 声明必须写明不再分发安装器
    assert "does not bundle" in tm.TOOL_NOTICES["npcap"]["note_en"].lower() or "not bundle" in tm.TOOL_NOTICES["npcap"]["note_en"].lower()
    rows_zh = tm.tool_notice_rows("zh-CN")
    rows_en = tm.tool_notice_rows("en-US")
    assert {r["key"] for r in rows_zh} == {"nmap", "nuclei", "fscan", "npcap"}
    assert all(r["note"] for r in rows_en)


# ---------------------------------------------------------------------------
# 3. 本地检测
# ---------------------------------------------------------------------------

def _fake_tool(root: Path, exe: str, content: str = "@echo version 1.2.3") -> Path:
    p = root / exe
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def test_scan_tool_source_priority(tmp_path: Path, monkeypatch) -> None:
    appdata_tools = tmp_path / "appdata_tools"
    shipped_root = tmp_path / "shipped"
    monkeypatch.setattr(tm, "app_tools_dir", lambda: appdata_tools)
    monkeypatch.setattr(tm, "_project_root", lambda: tmp_path / "project")

    # 1) 只有自定义路径
    custom = _fake_tool(tmp_path / "custom" / "nuclei", "nuclei.exe")
    path, src = tm._scan_tool("nuclei", "nuclei.exe", "nuclei", custom_path=str(custom))
    assert src == "user" and Path(path) == custom.resolve()

    # 2) 放进 APPDATA/tools 后，即使有自定义路径，自定义仍优先
    updated = _fake_tool(appdata_tools / "nuclei", "nuclei.exe")
    path, src = tm._scan_tool("nuclei", "nuclei.exe", "nuclei", custom_path="")
    assert src == "appdata" and Path(path) == updated.resolve()

    # 3) 移除 APPDATA 版本 → 落到项目 vendor_tools（local）
    updated.unlink()
    vend = _fake_tool(tmp_path / "project" / "vendor_tools" / "nuclei", "nuclei.exe")
    path, src = tm._scan_tool("nuclei", "nuclei.exe", "nuclei")
    assert src == "local" and Path(path) == vend.resolve()

    # 4) 全部不存在 → missing
    vend.unlink()
    path, src = tm._scan_tool("nuclei", "nuclei.exe", "nuclei")
    assert src in ("missing", "system")


def test_detect_tools_reports_found_tools(monkeypatch) -> None:
    """detect_tools 应返回 nmap/nuclei/fscan 三项且包含 source/version 字段。"""

    monkeypatch.setattr(tm, "_read_exe_version", lambda exe, args, timeout=8.0: "9.9.9")
    monkeypatch.setattr(tm, "_read_fscan_version", lambda exe, timeout=8.0: "8.8.8")
    fake_exe = str(Path(tm.__file__))  # 任意存在的文件充当可执行路径
    monkeypatch.setattr(tm, "_nmap_candidates", lambda custom_path="": [(fake_exe, "shipped")])
    monkeypatch.setattr(tm, "_scan_tool", lambda key, exe, d, custom_path="": (fake_exe, "appdata"))
    import netscope.utils as u

    monkeypatch.setattr(u, "find_nmap", lambda custom_path="": fake_exe)

    sts = tm.detect_tools()
    by_key = {s.key: s for s in sts}
    assert set(by_key) == {"nmap", "nuclei", "fscan"}
    assert by_key["nmap"].found and by_key["nmap"].version == "9.9.9"
    assert by_key["nuclei"].source == "appdata"
    assert by_key["fscan"].version == "8.8.8"
    assert by_key["nmap"].updatable is False
    assert by_key["nuclei"].updatable is True
    rows = tm.tools_summary(sts, "zh-CN")
    assert rows[1]["source"] == "独立更新版"
    assert tm.tools_summary(sts, "en-US")[1]["source"] == "Updated (user)"


# ---------------------------------------------------------------------------
# 4. 检查更新 / 更新安装流程（mock 网络）
# ---------------------------------------------------------------------------

def _make_nuclei_zip(exe_bytes: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("nuclei.exe", exe_bytes)
        zf.writestr("LICENSE.md", "MIT")
    return buf.getvalue()


def test_check_updates_marks_newer_versions(tmp_path: Path, monkeypatch) -> None:
    def fake_latest(progress_cb=None, cancel_event=None):
        return {
            "nuclei": {"latest": "3.12.0", "tag": "v3.12.0", "assets": [], "html_url": "", "error": ""},
            "fscan": {"latest": "2.2.4", "tag": "v2.2.4", "assets": [], "html_url": "", "error": ""},
            "nuclei-templates": {"latest": "10.5.4", "tag": "v10.5.4", "assets": [], "html_url": "", "error": ""},
        }

    monkeypatch.setattr(tm, "latest_versions", fake_latest)
    sts = [
        tm.ToolStatus(key="nmap", name="Nmap", found=True, version="7.98.0", source="shipped"),
        tm.ToolStatus(key="nuclei", name="Nuclei", found=True, version="3.11.1", source="shipped"),
        tm.ToolStatus(key="fscan", name="fscan", found=True, version="2.2.4", source="shipped"),
    ]
    upd = tm.check_updates(sts)
    by = {s.key: s for s in upd}
    assert by["nuclei"].latest_version == "3.12.0" and by["nuclei"].update_available is True
    assert by["fscan"].latest_version == "2.2.4" and by["fscan"].update_available is False
    assert by["nmap"].updatable is False


def test_update_fscan_rejects_bad_checksum_and_keeps_old(tmp_path: Path, monkeypatch) -> None:
    appdata_tools = tmp_path / "tools"
    monkeypatch.setattr(tm, "app_tools_dir", lambda: appdata_tools)
    dest_dir = appdata_tools / "fscan"
    dest_dir.mkdir(parents=True, exist_ok=True)
    old_exe = dest_dir / "fscan.exe"
    old_exe.write_bytes(b"OLD-FSCAN-BINARY")

    payload = b"NEW-FSCAN-BINARY-DATA"
    good_sha = hashlib.sha256(payload).hexdigest()

    def fake_json(url, timeout=20.0):
        assert "shadow1ng/fscan" in url
        return {
            "tag_name": "v2.3.0",
            "html_url": "https://github.com/shadow1ng/fscan/releases/tag/v2.3.0",
            "assets": [
                {"name": "checksums.txt", "browser_download_url": "https://example.invalid/checksums.txt", "size": 100},
                {"name": "fscan_2.3.0_windows_x64.exe", "browser_download_url": "https://example.invalid/fscan.exe", "size": len(payload)},
            ],
        }

    def fake_download(url, dest, progress_cb=None, cancel_event=None, timeout=60.0, retries=2):
        if url.endswith("checksums.txt"):
            dest.write_text(f"{'0' * 64}  fscan_2.3.0_windows_x64.exe\n", encoding="utf-8")
        else:
            dest.write_bytes(payload)

    monkeypatch.setattr(tm, "_http_get_json", fake_json)
    monkeypatch.setattr(tm, "_http_download", fake_download)

    # 官方校验和与下载内容不一致 → 必须拒绝并保留旧二进制
    with pytest.raises(RuntimeError, match="SHA256"):
        tm.update_fscan()
    assert old_exe.read_bytes() == b"OLD-FSCAN-BINARY"
    assert good_sha != "0" * 64

    # 修正校验和为正确值 → 安装成功、文件名正确、写下版本标记
    def fake_download_ok(url, dest, progress_cb=None, cancel_event=None, timeout=60.0, retries=2):
        if url.endswith("checksums.txt"):
            dest.write_text(f"{good_sha}  fscan_2.3.0_windows_x64.exe\n", encoding="utf-8")
        else:
            dest.write_bytes(payload)

    monkeypatch.setattr(tm, "_http_download", fake_download_ok)
    monkeypatch.setattr(tm, "_read_fscan_version", lambda exe, timeout=10.0: "2.3.0")
    res = tm.update_fscan()
    assert res["ok"] is True and res["version"] == "2.3.0"
    assert old_exe.read_bytes() == payload
    assert (dest_dir / "fscan_version.txt").read_text(encoding="utf-8").strip() == "2.3.0"


def test_update_nuclei_installs_and_verifies(tmp_path: Path, monkeypatch) -> None:
    appdata_tools = tmp_path / "tools"
    monkeypatch.setattr(tm, "app_tools_dir", lambda: appdata_tools)
    exe_bytes = b"NEW-NUCLEI-EXE-BYTES"
    zbytes = _make_nuclei_zip(exe_bytes)
    sha = hashlib.sha256(zbytes).hexdigest()

    def fake_json(url, timeout=20.0):
        assert "projectdiscovery/nuclei" in url
        return {
            "tag_name": "v3.12.0",
            "html_url": "https://github.com/projectdiscovery/nuclei/releases/tag/v3.12.0",
            "assets": [
                {"name": "nuclei_3.12.0_checksums.txt", "browser_download_url": "https://example.invalid/sums.txt", "size": 100},
                {"name": "nuclei_3.12.0_windows_amd64.zip", "browser_download_url": "https://example.invalid/nuclei.zip", "size": len(zbytes)},
            ],
        }

    def fake_download(url, dest, progress_cb=None, cancel_event=None, timeout=60.0, retries=2):
        if url.endswith("sums.txt"):
            dest.write_text(f"{sha}  nuclei_3.12.0_windows_amd64.zip\n", encoding="utf-8")
        else:
            dest.write_bytes(zbytes)

    monkeypatch.setattr(tm, "_http_get_json", fake_json)
    monkeypatch.setattr(tm, "_http_download", fake_download)
    monkeypatch.setattr(tm, "_read_exe_version", lambda exe, args, timeout=8.0: "3.12.0")
    res = tm.update_nuclei()
    assert res["ok"] is True
    installed = appdata_tools / "nuclei" / "nuclei.exe"
    assert installed.is_file() and installed.read_bytes() == exe_bytes
    assert (appdata_tools / "nuclei" / "LICENSE.md").is_file()


def test_update_tool_nmap_returns_manual_guidance() -> None:
    res = tm.update_tool("nmap")
    assert res["ok"] is False
    assert "nmap.org" in res["message"]
