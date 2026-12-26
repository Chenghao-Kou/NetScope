"""OpenVAS / Greenbone GVM 集成客户端（在线 GMP 联动 + 离线 XML 报告解析）。

两种使用方式：
1. 在线 GMP：通过 Greenbone 官方 python-gvm 库 TLS 连接 gvmd（默认 9390），支持连接测试、拉取配置、
   创建/复用目标与任务、轮询进度、取消任务（stop_task）与拉取 XML 报告归档；
2. XML 导入：直接解析 GSA 网页导出的 XML 报告文件，无需 OpenVAS 在线可达，可合并进统一风险台账。

凭据安全铁律：
- 密码绝不写入 settings.json、日志或异常文本（异常统一经 _sanitize 打码）；
- python-gvm 的 TLSConnection(password=...) 参数是 TLS-PSK 预共享密钥，不是登录密码；登录密码只能传给 gmp.authenticate()。
"""

from __future__ import annotations

import datetime as dt
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from lxml import etree

from .config import HISTORY_DIR, ensure_dirs
from .models import Finding, compute_canonical, normalize_severity

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


@dataclass
class OpenVasConnectionParams:
    host: str = ""
    port: int = 9390
    username: str = ""
    password: str = field(default="", repr=False)
    cafile: str = ""
    timeout_sec: int = 30

    def safe_dict(self) -> dict:
        """可写入 settings.json 的非敏感字段（绝不包含密码）。"""
        return {"host": self.host, "port": self.port, "username": self.username, "cafile": self.cafile, "timeout_sec": self.timeout_sec}


def _sanitize(msg: str, secret: str = "") -> str:
    if secret and len(secret) >= 2:
        return msg.replace(secret, "***")
    return msg


def _parse_response(data) -> etree._Element:
    if isinstance(data, etree._Element):
        return data
    if isinstance(data, str):
        raw = data.encode("utf-8")
    elif isinstance(data, bytes):
        raw = data
    else:
        raw = etree.tostring(data)
    start = raw.find(b"<")
    if start > 0:
        raw = raw[start:]
    return etree.fromstring(raw)


def _check_gmp_status(root: etree._Element, action: str) -> None:
    status = (root.get("status") or "").strip()
    if not status:
        return
    try:
        code = int(status)
    except ValueError:
        code = 0
    if 200 <= code < 300:
        return
    raise RuntimeError(f"{action} 失败（GMP 状态码 {status}）：{root.get('status_text') or (root.text or '').strip()[:200]}")


def _response_id(root: etree._Element) -> str:
    rid = root.get("id")
    if rid:
        return rid
    el = root.find(".//id")
    return el.text.strip() if el is not None and el.text else ""


def _connect_and_auth(params: OpenVasConnectionParams):
    """构造 python-gvm 连接上下文管理器（GMP 协议版本自动协商）。

    注意：这里只构造 TLSConnection（含 CA 证书可选参数），真正登录认证在进入 `with cm as gmp:` 后
    调用 `gmp.authenticate(username, password)` 完成。
    """
    from gvm.connections import TLSConnection
    from gvm.protocols.gmp import GMP

    if not params.host.strip() or not params.username or not params.password:
        raise ValueError("OpenVAS/GVM 服务器地址、用户名、密码不能为空。")
    kwargs = {
        "hostname": params.host.strip(),
        "port": int(params.port or 9390),
        "timeout": int(params.timeout_sec or 30),
        # 注意：TLSConnection 的 password 参数是 TLS-PSK 预共享密钥，绝不能传账号密码！
        "password": None,
    }
    if params.cafile and Path(params.cafile).is_file():
        kwargs["cafile"] = params.cafile
    conn = TLSConnection(**kwargs)
    cm = GMP(conn)
    return cm


def fetch_gvm_capabilities(params: OpenVasConnectionParams, progress_cb=None) -> dict:
    """测试连接、认证并拉取远端可用的扫描配置、扫描器与已有目标。"""
    cm = _connect_and_auth(params)

    def log(msg: str) -> None:
        if progress_cb:
            progress_cb(20, msg)

    try:
        log(f"正在通过 GMP（TLS/{params.port}）连接 {params.host} 并协商协议版本…")
        with cm as gmp:
            log("协商成功，正在发送认证凭据…")
            auth_root = _parse_response(gmp.authenticate(username=params.username, password=params.password))
            _check_gmp_status(auth_root, "OpenVAS 登录认证")

            ver_root = _parse_response(gmp.get_version())
            ver_el = ver_root.find(".//version")
            version_str = (ver_el.text.strip() if ver_el is not None and ver_el.text else "") or (ver_root.findtext(".//gmp_version") or "GMP")

            configs: list[dict] = []
            scanners: list[dict] = []
            targets: list[dict] = []

            try:
                log("正在读取扫描配置列表 (get_scan_configs)…")
                r_cfg = _parse_response(gmp.get_scan_configs(filter_string="rows=200"))
                for el in r_cfg.findall(".//config"):
                    cid, name = el.get("id"), el.findtext("name", "").strip()
                    if cid and name:
                        configs.append({"id": cid, "name": name})
            except Exception as exc:
                configs.append({"id": "", "name": f"读取配置失败：{_sanitize(str(exc), params.password)[:60]}"})

            try:
                log("正在读取扫描器列表 (get_scanners)…")
                r_sc = _parse_response(gmp.get_scanners(filter_string="rows=100"))
                for el in r_sc.findall(".//scanner"):
                    sid, name = el.get("id"), el.findtext("name", "").strip()
                    if sid and name:
                        scanners.append({"id": sid, "name": name})
            except Exception:
                pass

            try:
                log("正在读取已有目标列表 (get_targets)…")
                r_tg = _parse_response(gmp.get_targets(filter_string="rows=200"))
                for el in r_tg.findall(".//target"):
                    tid, name = el.get("id"), el.findtext("name", "").strip()
                    if tid and name:
                        hosts_txt = el.findtext("hosts", "") or ""
                        targets.append({"id": tid, "name": name, "hosts": hosts_txt[:120]})
            except Exception:
                pass

        return {
            "ok": True,
            "gmp_version": version_str,
            "configs": configs,
            "scanners": scanners,
            "targets": targets,
        }
    except Exception as exc:
        raise RuntimeError(_sanitize(str(exc), params.password)) from None


def _find_scanner_id(gmp, preferred_scanner_id: str = "") -> str:
    if preferred_scanner_id:
        return preferred_scanner_id
    r = _parse_response(gmp.get_scanners(filter_string="rows=100"))
    scanners = [(el.get("id"), (el.findtext("name") or "").strip()) for el in r.findall(".//scanner")]
    scanners = [(i, n) for i, n in scanners if i and n]
    if not scanners:
        # 默认 OpenVAS 扫描器 UUID（仅作兜底，正常会从上方的 get_scanners 拿到）
        return "08b69003-5fc2-4037-a479-93b781fb37a4"
    for i, n in scanners:
        if "openvas" in n.lower() or "community" in n.lower():
            return i
    return scanners[0][0]


def _find_config_id(gmp, config_id: str, config_name: str) -> tuple[str, str]:
    if config_id:
        # 也尽量返回名字供展示
        r = _parse_response(gmp.get_scan_configs(filter_string="rows=200"))
        for el in r.findall(".//config"):
            if el.get("id") == config_id:
                return config_id, el.findtext("name", "")
        return config_id, config_id
    r = _parse_response(gmp.get_scan_configs(filter_string="rows=200"))
    _check_gmp_status(r, "读取扫描配置")
    configs = [(el.get("id"), (el.findtext("name") or "").strip()) for el in r.findall(".//config")]
    configs = [(i, n) for i, n in configs if i and n]
    if not configs:
        raise RuntimeError("OpenVAS 服务器上没有可用的扫描配置（扫描配置可能尚未完成 Feed 同步，请在 GSA 中检查 Scan Configs）。")
    if config_name:
        for i, n in configs:
            if n == config_name or config_name.lower() in n.lower():
                return i, n
    for prefer in ("Full and fast", "Discovery", "Host Discovery"):
        for i, n in configs:
            if prefer.lower() in n.lower():
                return i, n
    return configs[0][0], configs[0][1]


def run_gvm_remote_scan(
    params: OpenVasConnectionParams,
    hosts: list[str],
    config_id: str = "",
    config_name: str = "",
    scanner_id: str = "",
    target_id: str = "",
    poll_interval_sec: float = 8.0,
    max_wait_sec: int = 5400,
    cleanup_created: bool = False,
    progress_cb=None,
    cancel_event=None,
    on_log=None,
) -> dict:
    """在远程 OpenVAS/GVM 上创建（或复用）目标与任务并执行扫描，拉取 XML 报告并转为 Finding。

    轮询与取消：按 poll_interval_sec 周期查询任务进度；收到 cancel_event 时向 gvmd 发送 stop_task 尝试远端停止；
    原始 XML 报告自动归档到 HISTORY_DIR 便于离线复盘与追溯。
    """
    import threading

    cancel_event = cancel_event or threading.Event()

    def prog(pct: int, msg: str) -> None:
        if progress_cb:
            progress_cb(max(0, min(100, int(pct))), msg)

    def log(msg: str) -> None:
        if on_log:
            on_log(msg)

    cm = _connect_and_auth(params)
    created_task_id = ""
    created_target_id = ""
    task_id = ""
    report_id = ""
    final_status = ""

    try:
        prog(2, f"正在连接 OpenVAS/GVM 管理端 {params.host}:{params.port} …")
        with cm as gmp:
            r_auth = _parse_response(gmp.authenticate(username=params.username, password=params.password))
            _check_gmp_status(r_auth, "OpenVAS 登录认证")
            log("OpenVAS 认证成功。")

            scanner = _find_scanner_id(gmp, scanner_id)
            cid, cname = _find_config_id(gmp, config_id, config_name)
            log(f"使用扫描配置：{cname} ({cid})")

            tid = target_id
            if not tid:
                name = f"NetScope_{time.strftime('%Y%m%d_%H%M%S')}"
                r_t = _parse_response(gmp.create_target(name=name, hosts=hosts))
                _check_gmp_status(r_t, "创建远程扫描目标")
                tid = _response_id(r_t)
                created_target_id = tid
                log(f"已创建远程目标 {name}（{len(hosts)} 个主机），ID={tid}")

            task_name = f"NetScope-Vuln-{time.strftime('%Y%m%d_%H%M%S')}"
            r_task = _parse_response(gmp.create_task(name=task_name, config_id=cid, target_id=tid, scanner_id=scanner))
            _check_gmp_status(r_task, "创建远程扫描任务")
            task_id = _response_id(r_task)
            created_task_id = task_id
            log(f"已创建任务 {task_name}，ID={task_id}")

            r_start = _parse_response(gmp.start_task(task_id))
            _check_gmp_status(r_start, "启动远程扫描任务")
            log("远程 OpenVAS 扫描已启动。")

            started = time.monotonic()
            while True:
                if cancel_event.is_set():
                    prog(98, "正在请求 OpenVAS 停止远端任务…")
                    log("收到本地取消指令，正在向 OpenVAS 发送 stop_task…")
                    try:
                        _parse_response(gmp.stop_task(task_id))
                    except Exception as exc:
                        log(f"停止请求异常（不影响本地退出）：{_sanitize(str(exc), params.password)[:120]}")
                    break
                elapsed = time.monotonic() - started
                if elapsed > max_wait_sec:
                    log(f"达到最长等待时间 {max_wait_sec}s，尝试停止远端任务并读取已生成部分报告。")
                    try:
                        _parse_response(gmp.stop_task(task_id))
                    except Exception:
                        pass
                    break

                r_t = _parse_response(gmp.get_task(task_id))
                t_el = r_t if r_t.tag == "task" else r_t.find(".//task")
                if t_el is None:
                    raise RuntimeError("get_task 返回中未找到任务详情。")
                st_text = (t_el.findtext("status") or "").strip()
                prog_txt = (t_el.findtext("progress") or "0").strip()
                try:
                    pct = int(prog_txt)
                except ValueError:
                    pct = 0
                lr = t_el.find("./last_report/report")
                if lr is None:
                    lr = t_el.find(".//report")
                if lr is not None and lr.get("id"):
                    report_id = lr.get("id", "")

                final_status = st_text
                prog(5 + int(min(100, max(0, pct)) * 0.9), f"OpenVAS 远端状态：{st_text or '未知'}（{pct}%），已等待 {int(elapsed)}s")
                log(f"[OpenVAS] 状态 {st_text} | 进度 {pct}%")

                if st_text.lower() in ("done", "stopped", "interrupted"):
                    break

                # 分段休眠，保证取消操作 0.5 秒内响应
                slept = 0.0
                while slept < poll_interval_sec and not cancel_event.is_set():
                    time.sleep(0.5)
                    slept += 0.5

            # 尝试提取报告 ID（若 Stop 后需再查一次最新 task）
            if not report_id and task_id:
                try:
                    r_t = _parse_response(gmp.get_task(task_id))
                    t_el = r_t if r_t.tag == "task" else r_t.find(".//task")
                    if t_el is not None:
                        lr = t_el.find("./last_report/report")
                        if lr is None:
                            lr = t_el.find(".//report")
                        if lr is not None:
                            report_id = lr.get("id", "")
                except Exception:
                    pass

            findings: list[Finding] = []
            saved_xml = ""
            meta: dict = {}
            if report_id and not (cancel_event.is_set() and not report_id):
                prog(97, "扫描结束，正在从 OpenVAS 拉取 XML 详细报告…")
                rep_xml = gmp.get_report(report_id, details=True, ignore_pagination=True)
                raw_text = rep_xml if isinstance(rep_xml, str) else (rep_xml.decode("utf-8", errors="replace") if isinstance(rep_xml, bytes) else etree.tostring(rep_xml, encoding="unicode"))
                ensure_dirs()
                out_path = HISTORY_DIR / f"openvas_report_{time.strftime('%Y%m%d_%H%M%S')}.xml"
                out_path.write_text(raw_text, encoding="utf-8")
                saved_xml = str(out_path)
                findings, meta = parse_gvm_report_xml(raw_text)
                log(f"已解析 OpenVAS 报告：{len(findings)} 条结果，归档到 {saved_xml}")
            elif cancel_event.is_set():
                prog(100, "已取消本地等待（远端停止指令已发送；OpenVAS 服务器可能仍需片刻生成部分报告）。")

            if cleanup_created:
                try:
                    if created_task_id:
                        _parse_response(gmp.delete_task(created_task_id, ultimate=False))
                        log("已按设置清理本次创建的远端临时任务。")
                except Exception as exc:
                    log(f"清理临时任务失败（可手动在 GSA 删除）：{str(exc)[:100]}")
                try:
                    if created_target_id:
                        _parse_response(gmp.delete_target(created_target_id, ultimate=False))
                        log("已按设置清理本次创建的远端临时目标。")
                except Exception:
                    pass

        return {
            "findings": findings,
            "xml_path": saved_xml,
            "task_id": task_id,
            "report_id": report_id,
            "status": final_status or ("cancelled" if cancel_event.is_set() else "unknown"),
            "meta": meta,
            "config_name": cname,
        }
    except Exception as exc:
        raise RuntimeError(_sanitize(str(exc), params.password)) from None


def parse_gvm_report_xml(xml_source: str | bytes | Path) -> tuple[list[Finding], dict]:
    """解析 OpenVAS / GVM 导出的 XML 报告（支持完整 <report> 或 <get_report_response> 包裹格式）。"""
    if isinstance(xml_source, Path) or (isinstance(xml_source, str) and not xml_source.lstrip().startswith("<")):
        raw_bytes = Path(xml_source).read_bytes()
        root = ET.fromstring(raw_bytes)
    else:
        raw = xml_source.encode("utf-8") if isinstance(xml_source, str) else bytes(xml_source)
        start = raw.find(b"<")
        root = ET.fromstring(raw[start:] if start > 0 else raw)

    report_root = root if root.tag == "report" else root.find(".//report")
    if report_root is None:
        # 某些精简导出根节点直接包含 results
        report_root = root
    results = report_root.findall(".//results/result") or root.findall(".//result")

    findings: list[Finding] = []
    skipped_fp = 0
    hosts_seen: set[str] = set()
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    for r in results:
        name = (r.findtext("name") or "").strip()
        nvt_el = r.find("nvt")
        nvt_name = (nvt_el.findtext("name") or "").strip() if nvt_el is not None else ""
        title = name or nvt_name or "OpenVAS 检测结果"
        oid = (nvt_el.findtext("oid") or "").strip() if nvt_el is not None else ""
        threat = (r.findtext("threat") or "").strip().lower()
        sev_str = (r.findtext("severity") or "0").strip()
        try:
            sev_val = float(sev_str)
        except ValueError:
            sev_val = 0.0

        if threat == "false positive":
            skipped_fp += 1
            continue
        if threat == "critical":
            sev = "critical"
        elif threat == "high":
            sev = "high"
        elif threat == "medium":
            sev = "medium"
        elif threat == "low":
            sev = "low"
        elif threat in ("log", "none", "false positive"):
            sev = "info"
        else:
            sev = normalize_severity(sev_val)

        # 主机地址：优先 host/ip，其次 host 文本
        host = ""
        h_el = r.find("host")
        if h_el is not None:
            host = (h_el.findtext("ip") or "").strip() or (h_el.text or "").strip()
            if not host:
                for child in h_el:
                    if child.tag == "ip" and child.text:
                        host = child.text.strip()
                        break
        if not host:
            continue

        port_txt = (r.findtext("port") or "").strip()
        pm = re.match(r"^(\d+)(?:/(\w+))?", port_txt)
        port = int(pm.group(1)) if pm else 0
        proto = (pm.group(2) if pm and pm.group(2) else "tcp").lower()

        nvt_xml = ET.tostring(nvt_el, encoding="unicode") if nvt_el is not None else ""
        desc = (r.findtext("description") or "").strip()
        sol = (r.findtext("solution") or "").strip()
        cves = sorted({m.upper() for m in CVE_RE.findall(nvt_xml + "\n" + desc)})

        refs: list[str] = []
        if nvt_el is not None:
            for ref in nvt_el.iter():
                if ref.tag.endswith("ref"):
                    u = ref.get("url") or ""
                    if u.startswith("http") and u not in refs:
                        refs.append(u)
        m_urls = re.findall(r"https?://[^\s<>\"']+", nvt_xml)
        for u in m_urls:
            if u not in refs and len(refs) < 12:
                refs.append(u)

        cvss_val = round(sev_val, 1) if 0.1 <= sev_val <= 10.0 else None
        finding = Finding(
            host=host,
            port=port,
            protocol=proto,
            title=title[:180],
            severity=sev,
            canonical=compute_canonical("OpenVAS/GVM", oid, title, cves),
            rule_id=oid or title[:40],
            cvss=cvss_val,
            cve_ids=cves,
            tools=["OpenVAS/GVM"],
            tool_evidence={"OpenVAS/GVM": f"NVT: {oid}\n威胁等级标签: {threat or '未知'} (评分 {sev_str})\n端口: {port_txt}\n\n{desc[:3500]}"[:4800]},
            description=desc[:3500] or title,
            remediation=(sol[:2500] if sol else "请按上方描述中的 OpenVAS NVT 修复建议升级对应组件或调整服务配置。"),
            confidence="较高（OpenVAS NVT）",
            references=refs,
        )
        findings.append(finding)
        hosts_seen.add(host)
        by_sev[finding.severity] = by_sev.get(finding.severity, 0) + 1

    meta = {
        "results": len(results),
        "imported": len(findings),
        "skipped_false_positive": skipped_fp,
        "unique_hosts": len(hosts_seen),
        "by_severity": by_sev,
    }
    return findings, meta
