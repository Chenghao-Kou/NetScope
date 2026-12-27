from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from netscope import APP_NAME, __version__
from netscope.nmap_parse import parse_nmap_xml
from netscope.utils import find_nmap, run_capture


def make_icon() -> Path:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtGui import QGuiApplication

    from netscope.ui.icons import save_ico

    app = QGuiApplication.instance() or QGuiApplication([])
    ico_path = ROOT / "assets" / "netscope.ico"
    ok = save_ico(ico_path)
    if not ok or not ico_path.is_file():
        raise RuntimeError("生成 netscope.ico 失败")
    _ = app
    print(f"[1/6] 图标已生成：{ico_path}", flush=True)
    return ico_path


def run_pyinstaller(ico_path: Path) -> Path:
    dist_dir = ROOT / "dist"
    work_dir = ROOT / "build"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--windowed",
        "--onedir",
        "--name",
        "NetScope",
        "--icon",
        str(ico_path),
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(ROOT / "tools"),
        "--paths",
        str(ROOT),
        "--hidden-import",
        "scapy.all",
        "--collect-submodules",
        "gvm",
        "--hidden-import",
        "lxml.etree",
        # 多语言模块显式列入隐藏导入，避免词典子模块在打包后缺失
        *[
            arg
            for mod in (
                "netscope.i18n",
                "netscope.i18n_en",
                "netscope.i18n_en_core",
                "netscope.i18n_en_pages",
                "netscope.i18n_en_backend",
                "netscope.i18n_en_templates",
                "netscope.i18n_en_extra",
                "netscope.ui.i18n_qt",
            )
            for arg in ("--hidden-import", mod)
        ],
        str(ROOT / "main.py"),
    ]
    print("[2/6] 运行 PyInstaller（约 1-3 分钟）…", flush=True)
    print("      " + " ".join(cmd[:8]), flush=True)
    rc = subprocess.call(cmd, cwd=str(ROOT))
    if rc != 0:
        raise RuntimeError(f"PyInstaller 构建失败，退出码 {rc}")
    exe = dist_dir / "NetScope" / "NetScope.exe"
    if not exe.is_file():
        raise RuntimeError(f"未找到预期产物：{exe}")
    print(f"      主程序已生成：{exe} ({exe.stat().st_size / 1024:.0f} KB)", flush=True)
    return exe


def _ignore_nmap(_directory: str, names: list[str]) -> set[str]:
    excluded = set()
    for n in names:
        low = n.lower()
        if low in ("uninstall.exe", "zenmap.lnk", "zenmap", "zenmap_readme") or low.startswith("zenmap"):
            excluded.add(n)
    return excluded


def bundle_nmap_and_drivers(exe: Path) -> Path:
    src_nmap = Path(find_nmap()).resolve().parent if find_nmap() else None
    if not src_nmap or not (src_nmap / "nmap.exe").is_file():
        raise RuntimeError("无法定位源 Nmap 安装目录，无法打包 Nmap。")
    pkg_dir = exe.parent
    dst_nmap = pkg_dir / "nmap"
    print(f"[3/6] 复制便携 Nmap：{src_nmap} -> {dst_nmap}", flush=True)
    shutil.copytree(src_nmap, dst_nmap, dirs_exist_ok=True, ignore=_ignore_nmap)
    for required in ("nmap.exe", "nmap-services", "nmap-os-db", "nmap-mac-prefixes", "scripts/script.db", "LICENSE"):
        if not (dst_nmap / required).exists():
            raise RuntimeError(f"便携 Nmap 缺少关键文件：{required}")

    # 合规（v1.3.1）：Npcap 免费许可证不允许随其他软件再分发，因此**不再随包 Npcap 安装器**。
    # 若旧构建目录里残留 drivers/ 文件夹（含 npcap*.exe），一并清理，确保分发物中不含 Npcap 安装程序。
    drivers_dir = pkg_dir / "drivers"
    if drivers_dir.exists():
        shutil.rmtree(drivers_dir, ignore_errors=True)
    print("      Npcap 安装器：按 Npcap 许可证要求不随包分发（软件内引导至 npcap.com 官方下载页）", flush=True)

    # 随包 Nuclei（官方 MIT 开源扫描器 + MIT LICENSE + 压缩官方模板包，首次运行按需自动解压）
    src_nuclei = ROOT / "vendor_tools" / "nuclei"
    if (src_nuclei / "nuclei.exe").is_file():
        dst_nuclei = pkg_dir / "tools" / "nuclei"
        dst_nuclei.mkdir(parents=True, exist_ok=True)
        for name in ("nuclei.exe", "LICENSE.md", "README.md", "README_CN.md", "nuclei-templates.zip"):
            if (src_nuclei / name).is_file():
                shutil.copy2(src_nuclei / name, dst_nuclei / name)
        print(f"      Nuclei 与压缩模板包已随包：{dst_nuclei}", flush=True)

    # 随包 fscan（官方 SHA256 校验版 + MIT LICENSE）
    src_fscan = ROOT / "vendor_tools" / "fscan"
    if (src_fscan / "fscan.exe").is_file():
        dst_fscan = pkg_dir / "tools" / "fscan"
        dst_fscan.mkdir(parents=True, exist_ok=True)
        for name in ("fscan.exe", "LICENSE.txt", "fscan_help.txt"):
            if (src_fscan / name).is_file():
                shutil.copy2(src_fscan / name, dst_fscan / name)
        print(f"      fscan 已随包：{dst_fscan}", flush=True)

    return dst_nmap


def verify_packaged_artifacts(exe: Path) -> dict:
    print("[4/6] 验证打包后的 exe 自检与随包便携 Nmap…", flush=True)
    pkg_dir = exe.parent
    nmap_exe = pkg_dir / "nmap" / "nmap.exe"

    # 1) 打包后的 NetScope.exe 运行 --self-check 输出 JSON 并退出 0
    check_json = pkg_dir / "selfcheck_packaged.json"
    p = subprocess.run([str(exe), "--self-check", str(check_json)], cwd=str(ROOT), timeout=60)
    if p.returncode != 0 or not check_json.is_file():
        raise RuntimeError(f"打包后的 NetScope.exe 自检失败，退出码 {p.returncode}")
    selfcheck_data = json.loads(check_json.read_text(encoding="utf-8"))
    if not selfcheck_data.get("ok"):
        raise RuntimeError(f"打包自检报告 ok=False：{selfcheck_data.get('errors')}")
    if not selfcheck_data.get("nmap_bundled_with_exe"):
        raise RuntimeError(f"打包程序未使用随包 Nmap，而是：{selfcheck_data.get('nmap_path')}")
    # 把自检 JSON 移到 history 之外的构建报告，不留在便携目录里（保持分发目录干净）
    report_check_json = ROOT / "dist" / "packaged_selfcheck.json"
    shutil.move(str(check_json), str(report_check_json))

    # 2) 脱离原安装 PATH 调用随包 nmap.exe --version
    clean_env = os.environ.copy()
    clean_env["PATH"] = r"C:\Windows\System32;C:\Windows"
    code, out, err = run_capture([str(nmap_exe), "--version"], timeout=20)
    if code != 0 or "Nmap version" not in out:
        # run_capture 继承当前环境，再用干净 env 子进程复核一次
        proc = subprocess.run([str(nmap_exe), "--version"], capture_output=True, text=True, env=clean_env, cwd=str(ROOT), timeout=20)
        if proc.returncode != 0 or "Nmap version" not in proc.stdout:
            raise RuntimeError(f"随包 nmap.exe 在纯净环境下无法运行：{proc.stdout} {proc.stderr}")
        nmap_ver_line = proc.stdout.splitlines()[0]
    else:
        nmap_ver_line = out.splitlines()[0]

    # 3) 在干净 PATH + 非 Nmap 工作目录下实测随包 Nmap 的 ARP 扫描和厂商库
    inv_gw = ""
    try:
        from netscope.inventory import SystemInventory

        primary = SystemInventory().primary_interface()
        inv_gw = primary.gateway if primary else ""
    except Exception:
        inv_gw = ""
    arp_result = {"tested": False}
    if inv_gw:
        arp_proc = subprocess.run(
            [str(nmap_exe), "-sn", "-n", "-PR", inv_gw, "-oX", "-"],
            capture_output=True,
            env=clean_env,
            cwd=str(ROOT),
            timeout=30,
        )
        xml_bytes = arp_proc.stdout
        xml_text = xml_bytes.decode("utf-8", errors="replace")
        start = xml_text.find("<nmaprun")
        end = xml_text.rfind("</nmaprun>")
        if arp_proc.returncode == 0 and start >= 0 and end > start:
            rep = parse_nmap_xml(xml_text[start : end + 11])
            arp_result = {
                "tested": True,
                "target": inv_gw,
                "hosts_up": len(rep.hosts),
                "mac": rep.hosts[0].mac if rep.hosts else "",
                "vendor": rep.hosts[0].vendor if rep.hosts else "",
                "success": bool(rep.hosts and rep.hosts[0].mac),
            }
        else:
            arp_result = {"tested": True, "target": inv_gw, "success": False, "stderr": arp_proc.stderr.decode("utf-8", errors="replace")[-300:]}

    # 验证随包 Nuclei 与 fscan 在纯净 PATH 下可独立运行且被 frozen exe 优先选中
    bundled_nuclei = pkg_dir / "tools" / "nuclei" / "nuclei.exe"
    bundled_fscan = pkg_dir / "tools" / "fscan" / "fscan.exe"
    nuclei_check = {"bundled": bundled_nuclei.is_file()}
    if bundled_nuclei.is_file():
        pn = subprocess.run([str(bundled_nuclei), "-version"], capture_output=True, text=True, env=clean_env, cwd=str(ROOT), timeout=40)
        nout = pn.stdout + pn.stderr
        nuclei_check.update({"exit_code": pn.returncode, "version_text": nout.strip().splitlines()[0] if nout.strip() else "", "ok": pn.returncode == 0 and "3.11" in nout})
    nuclei_check["used_by_selfcheck"] = selfcheck_data.get("cli_availability", {}).get("nuclei", "") == str(bundled_nuclei.resolve())

    fscan_check = {"bundled": bundled_fscan.is_file()}
    if bundled_fscan.is_file():
        import tempfile

        iso = Path(tempfile.mkdtemp(prefix="ns_pkg_fscan_verify_"))
        try:
            pf = subprocess.run([str(bundled_fscan), "-help"], capture_output=True, text=True, env=clean_env, cwd=str(iso), timeout=20, encoding="utf-8", errors="replace")
            fout = (pf.stdout or "") + (pf.stderr or "")
            fscan_check.update({"exit_code": pf.returncode, "has_nobr": "-nobr" in fout, "ok": "-nobr" in fout and "-noredis" in fout})
        finally:
            try:
                shutil.rmtree(iso, ignore_errors=True)
            except Exception:
                pass
    fscan_check["used_by_selfcheck"] = selfcheck_data.get("cli_availability", {}).get("fscan", "") == str(bundled_fscan.resolve())

    # 验证随包模板压缩包在需要时可解压（此处验证 zip 可正常打开且条目充足）
    tpl_zip = pkg_dir / "tools" / "nuclei" / "nuclei-templates.zip"
    import zipfile

    tpl_zip_count = 0
    if tpl_zip.is_file():
        with zipfile.ZipFile(tpl_zip) as zf:
            tpl_zip_count = sum(1 for n in zf.namelist() if n.endswith(".yaml"))

    result = {
        "exe": str(exe),
        "exe_size_mb": round(exe.stat().st_size / 1024 / 1024, 2),
        "selfcheck_ok": selfcheck_data.get("ok"),
        "ui_pages_constructed": selfcheck_data.get("ui_check", {}).get("pages_constructed", []),
        "selfcheck_uses_bundled_nmap": selfcheck_data.get("nmap_bundled_with_exe"),
        "bundled_nmap_path": str(nmap_exe),
        "bundled_nmap_version": nmap_ver_line,
        "bundled_arp_portable_test": arp_result,
        "npcap_installer_bundled": "",  # v1.3.1：按 Npcap 许可证不随包分发安装器
        "npcap_installer_policy": "NOT bundled (Npcap license forbids redistribution; users download from npcap.com)",
        "bundled_nuclei_check": nuclei_check,
        "bundled_fscan_check": fscan_check,
        "bundled_nuclei_templates_yaml_in_zip": tpl_zip_count,
    }
    (ROOT / "dist" / "build_verification.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    if (
        not selfcheck_data.get("ok")
        or (inv_gw and not arp_result.get("success"))
        or (nuclei_check["bundled"] and not (nuclei_check.get("ok") and nuclei_check.get("used_by_selfcheck")))
        or (fscan_check["bundled"] and not (fscan_check.get("ok") and fscan_check.get("used_by_selfcheck")))
        or tpl_zip_count < 500
    ):
        raise RuntimeError("随包 Nmap 实测验证未通过，请查看 dist/build_verification.json")
    return result


def copy_docs_and_zip(exe: Path) -> Path:
    pkg_dir = exe.parent
    for doc_name in ("使用说明.txt", "README.md", "README.zh-CN.md", "THIRD_PARTY_NOTICES.md", "LICENSE", "LICENSE-GPL-2.0.txt"):
        src = ROOT / doc_name
        if src.is_file():
            shutil.copy2(src, pkg_dir / doc_name)
    # 启动说明标记文件：让解压用户第一眼看到双击谁
    (pkg_dir / "双击这里启动 NetScope.txt").write_text(
        "请双击同目录下的 NetScope.exe 启动 NetScope 网络分析工作台（v" + __version__ + "）。\n"
        "nmap\\ 为随包内置的第三方工具 Nmap，tools\\nuclei 与 tools\\fscan 为随包内置的第三方开源扫描器（均为独立第三方工具，非本软件作者编写，请遵守各自许可条款，详见 THIRD_PARTY_NOTICES.md）。\n"
        "请不要单独移动 NetScope.exe 到其他文件夹。\n"
        "首次在新电脑运行 Nuclei 模板扫描时，软件会自动把随包压缩的官方模板包解压到 %APPDATA%\\NetScope\\tools\\nuclei-templates（只需一次，约十几秒）。\n"
        "Npcap 抓包驱动因许可证不允许随软件再分发，未随包附带：如需 ARP/SYN/OS 识别请在【设置与诊断】点击“打开 Npcap 官方下载页”自行下载安装（未安装时 Connect 扫描等基础功能仍可用）。\n"
        "Nuclei / fscan 可在【设置与诊断】->【第三方工具检测与独立更新】中一键从官方 GitHub Release 检测并更新。\n",
        encoding="utf-8",
    )

    folder_size_mb = sum(f.stat().st_size for f in pkg_dir.rglob("*") if f.is_file()) / 1024 / 1024
    print(f"[5/6] 便携目录总大小：{folder_size_mb:.1f} MB，开始压缩便携 ZIP…", flush=True)
    t0 = time.time()
    base = ROOT / "dist" / f"NetScope-v{__version__}-win64-bundled-Nmap"
    zip_path = Path(shutil.make_archive(str(base), "zip", root_dir=str(pkg_dir.parent), base_dir=pkg_dir.name))
    zip_mb = zip_path.stat().st_size / 1024 / 1024
    print(f"[6/6] 便携 ZIP 生成完成：{zip_path} ({zip_mb:.1f} MB，耗时 {time.time() - t0:.1f}s)", flush=True)
    return zip_path


def main() -> int:
    t0 = time.time()
    ico = make_icon()
    exe = run_pyinstaller(ico)
    bundle_nmap_and_drivers(exe)
    verify_packaged_artifacts(exe)
    copy_docs_and_zip(exe)
    print(f"\n全部打包与验证成功，总耗时 {time.time() - t0:.1f} 秒。", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
