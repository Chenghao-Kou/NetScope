"""跨页面、跨会话持久化情报聚合引擎（IntelEngine）。

职责：
- 汇聚所有页面的扫描资产、端口扫描结果、Nmap/OpenVAS/fscan 报告与漏洞发现；
- 自动吸收本机网卡/监听/ARP 邻居上下文与历史报告目录（按文件 mtime 增量去重）；
- 为每台设备维护主机画像、MAC 变更史、端口状态时间戳、来源追溯、备注标签与快照差异；
- 维护跨工具去重的风险台账（open / ignored / resolved 生命周期与复现重开）；
- 生成全局中文分析洞察（analysis_summary）供情报汇总中心与 HTML 综合报告使用。

线程安全与持久化：
- 所有内部字典读写均在 threading.RLock 保护下完成；
- 扫描流式结果高频到达时内存立即生效、磁盘节流写（save_throttled，默认 8 秒间隔），flush() 采用临时文件原子替换。
- 纯 Python 实现、不 import Qt，可用 pytest 配合 storage_dir=tmp_path 完全隔离测试。
"""

from __future__ import annotations

import copy
import json
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any

from .config import APP_DATA_DIR, HISTORY_DIR, ensure_dirs
from .models import Finding, HostInfo, PortInfo, SEVERITY_CN, SEVERITY_ORDER
from .openvas_client import parse_gvm_report_xml
from .ports import SERVICE_DB
from .utils import is_locally_administered_mac, parse_arp_output, run_capture

ASSETS_FILE = APP_DATA_DIR / "intel_assets.json"
FINDINGS_FILE = APP_DATA_DIR / "intel_findings.json"

VALID_FINDING_STATUS = {"open", "ignored", "resolved"}

# 每台设备 port_states 中“非 open 状态记录”的最大保留条数（open 端口永不裁剪）。
# 背景：v1.2.0 把全端口扫描测过的 65535 个 closed 端口全部写入 port_states，单台记录膨胀到 4.7MB 引发 UI 假死。
# port_states 的职责是追踪“当前开放端口”与“曾开放端口的最近状态变化”，从未开放过的端口无需持久化。
MAX_CLOSED_PORT_STATES = 256


class IntelEngine:
    """跨页面、跨会话持久化资产与漏洞情报聚合引擎（线程安全，纯 Python 不依赖 Qt）。"""

    def __init__(self, oui=None, inventory=None, storage_dir: Path | None = None) -> None:
        base = Path(storage_dir) if storage_dir is not None else APP_DATA_DIR
        self.assets_file = base / "intel_assets.json"
        self.findings_file = base / "intel_findings.json"
        self.oui = oui
        self.inventory = inventory
        self._lock = threading.RLock()
        self.records: dict[str, dict[str, Any]] = {}
        self.findings: dict[str, dict[str, Any]] = {}
        self.source_files: dict[str, dict[str, Any]] = {}  # key = 文件绝对路径，value 含 mtime 用于增量去重
        self.network_context: dict[str, Any] = {}
        self._dirty_assets = False
        self._dirty_findings = False
        self._last_save = 0.0
        self._load()

    # ---------------- 持久化 ----------------

    def _load(self) -> None:
        migrated_pruned = False
        try:
            if self.assets_file.is_file():
                data = json.loads(self.assets_file.read_text(encoding="utf-8"))
                self.records = data.get("records", {}) or {}
                self.source_files = data.get("source_files", {}) or {}
                self.network_context = data.get("network_context", {}) or {}
                # 旧版本数据自动瘦身迁移：清理历史遗留的海量 closed 端口记录，将非 open 状态收敛到有界规模
                for rec in self.records.values():
                    if isinstance(rec, dict) and self._prune_port_states(rec):
                        migrated_pruned = True
                if migrated_pruned:
                    self._dirty_assets = True
        except Exception:
            self.records = {}
        try:
            if self.findings_file.is_file():
                data = json.loads(self.findings_file.read_text(encoding="utf-8"))
                items = data.get("findings", {}) or {}
                self.findings = items if isinstance(items, dict) else {}
        except Exception:
            self.findings = {}

    @staticmethod
    def _atomic_write(path: Path, data: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        # 临时文件名附带线程 ID，防止极端情况下主线程与后台队列同时 flush 互踩同一个 .tmp 文件
        tmp = path.with_name(f"{path.name}.{threading.get_ident()}.tmp")
        # 紧凑序列化（不带 indent）：在已瘦身的有界数据上进一步减少序列化 CPU 与磁盘写入量
        tmp.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        tmp.replace(path)

    @staticmethod
    def _prune_port_states(rec: dict, max_closed: int = MAX_CLOSED_PORT_STATES) -> bool:
        """裁剪 port_states 中过多的非 open 记录（按最近时间保留），返回是否发生了裁剪。

        open 端口全部保留；非 open 端口（如历史 closed/filtered）最多保留 max_closed 条。
        """

        pst = rec.get("port_states")
        if not isinstance(pst, dict) or not pst:
            return False
        non_open_keys = [
            k for k, v in pst.items()
            if not isinstance(v, dict) or not str(v.get("state", "")).startswith("open")
        ]
        if len(non_open_keys) <= max_closed:
            return False
        # 按时间戳从新到旧排序，保留最近的非 open 记录；异常结构优先淘汰
        def _ts_of(key: str) -> float:
            val = pst.get(key)
            if isinstance(val, dict):
                try:
                    return float(val.get("ts", 0))
                except (TypeError, ValueError):
                    return 0.0
            return 0.0

        non_open_keys.sort(key=_ts_of, reverse=True)
        for k in non_open_keys[max_closed:]:
            pst.pop(k, None)
        return True

    def save_throttled(self, min_interval: float = 8.0) -> None:
        with self._lock:
            if time.monotonic() - self._last_save < min_interval:
                return
            self.flush()

    def flush(self) -> None:
        with self._lock:
            try:
                ensure_dirs()
                if self._dirty_assets:
                    self._atomic_write(self.assets_file, {
                        "records": self.records,
                        "source_files": self.source_files,
                        "network_context": self.network_context,
                        "saved_at": time.time(),
                    })
                    self._dirty_assets = False
                if self._dirty_findings:
                    self._atomic_write(self.findings_file, {
                        "findings": self.findings,
                        "saved_at": time.time(),
                    })
                    self._dirty_findings = False
            except OSError:
                pass
            self._last_save = time.monotonic()

    # ---------------- 内部工具 ----------------

    def _new_record(self, ip: str, now: float | None = None) -> dict[str, Any]:
        now = now or time.time()
        return {
            "ip": ip,
            "host": HostInfo(ip=ip).to_dict(),
            "custom_name": "",
            "note": "",
            "mac_history": [],
            "timeline": [],
            "snapshots": [],
            "sources": [],
            "port_states": {},  # "80": {"state": "open", "ts":..., "proto": "tcp"}
            "first_seen_ts": now,
            "last_ingest_ts": now,
        }

    @staticmethod
    def _timeline(rec: dict, kind: str, text: str, ts: float | None = None) -> None:
        rec["timeline"].append({"ts": ts or time.time(), "kind": kind, "text": text[:260]})
        if len(rec["timeline"]) > 240:
            rec["timeline"] = rec["timeline"][-240:]

    def _current_open_ports(self, rec: dict) -> list[int]:
        out = []
        for k, st in rec.get("port_states", {}).items():
            if str(st.get("state", "")).startswith("open") and str(st.get("proto", "tcp")).lower() == "tcp":
                try:
                    out.append(int(k))
                except ValueError:
                    pass
        return sorted(set(out))

    def risk_counts_for_host(self, ip: str, include_nonopen: bool = False) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for fd in self.findings.values():
            if fd.get("host") != ip:
                continue
            st = fd.get("status", "open")
            if not include_nonopen and st != "open":
                continue
            sev = fd.get("severity", "medium")
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def _append_snapshot(self, rec: dict, label: str, force: bool = False) -> None:
        now = time.time()
        merged = HostInfo.from_dict(rec["host"])
        snaps = rec["snapshots"]
        snap = {
            "ts": now,
            "source": label,
            "os": merged.os_name,
            "mac": merged.mac,
            "hostname": merged.hostname,
            "open_ports": self._current_open_ports(rec),
            "risk": self.risk_counts_for_host(rec["ip"]),
        }
        if snaps and not force and now - float(snaps[-1].get("ts", 0)) < 30:
            # 30 秒内的连续批次只刷新最后一份快照，避免一次扫描产生十几份重复快照
            snaps[-1] = snap
        else:
            snaps.append(snap)
            if len(snaps) > 10:
                rec["snapshots"] = snaps[-10:]

    def _note_mac(self, rec: dict, mac: str, now: float) -> bool:
        if not mac:
            return False
        for entry in rec["mac_history"]:
            if entry.get("mac") == mac:
                entry["last_seen"] = now
                return False
        rec["mac_history"].append({"mac": mac, "first_seen": now, "last_seen": now})
        return True

    # ---------------- 资产信息汇入 ----------------

    def ingest_hosts(
        self,
        hosts: list[HostInfo],
        kind: str = "scan",
        label: str = "扫描结果",
        ports_observed: bool | None = None,
        snapshot: bool = False,
        source_ref: str = "",
        save: bool = True,
        tested_ports_map: dict[str, set[int]] | None = None,
    ) -> list[str]:
        """批量吸收主机资产进情报池，返回本次产生的变更摘要列表（端口变化、MAC 变化、OS 变化等）。

        ports_observed / tested_ports_map：指明哪些端口本轮确实测试过；只有测过的端口才能标记为 closed，
        没测过的历史开放端口绝不误标关闭，避免快照对比产生“端口大量消失”的假差异。
        """
        changes: list[str] = []
        now = time.time()
        with self._lock:
            for h in hosts:
                if not isinstance(h, HostInfo) or not h.ip:
                    continue
                po = ports_observed if ports_observed is not None else bool(h.ports)
                rec = self.records.get(h.ip)
                is_new = rec is None
                if rec is None:
                    rec = self._new_record(h.ip, now)
                    self.records[h.ip] = rec

                old_host = HostInfo.from_dict(rec["host"])
                before_open = set(self._current_open_ports(rec))

                # 合并主机字段与端口详情
                merged = old_host.merge(h)
                # 对于本次扫描实测为 closed 的端口，把端口详情状态也更新为 closed（merge 的 max-state 逻辑不会把 open 改 closed）
                for tested_p in h.ports:
                    if tested_p.state == "closed":
                        for existing_p in merged.ports:
                            if existing_p.key() == tested_p.key() and existing_p.state.startswith("open"):
                                existing_p.state = "closed"
                if merged.hostname and merged.hostname not in merged.aliases:
                    merged.aliases.append(merged.hostname)
                for nb in merged.netbios_names:
                    if nb and nb not in merged.aliases and nb != merged.workgroup:
                        merged.aliases.append(nb)
                merged.aliases = merged.aliases[:14]
                if h.status == "up":
                    merged.status = "up"
                elif merged.status != "up" and h.status == "neighbor":
                    merged.status = "neighbor"
                rec["host"] = merged.to_dict()
                rec["last_ingest_ts"] = now

                # 来源记录（5 分钟内同标签合并为一条）
                src_list = rec["sources"]
                if src_list and src_list[-1].get("label") == label and now - src_list[-1].get("ts", 0) < 300:
                    src_list[-1]["ts"] = now
                else:
                    src_list.append({"ts": now, "kind": kind, "label": label[:140], "ref": source_ref[:300]})
                    if len(src_list) > 40:
                        rec["sources"] = src_list[-40:]

                # MAC 历史与变更告警
                mac_is_new = self._note_mac(rec, h.mac, now)
                if not is_new and h.mac and old_host.mac and h.mac.upper() != old_host.mac.upper():
                    msg = f"MAC 地址变化：{old_host.mac} → {h.mac}（可能设备更换、IP 重新分配或存在 ARP 冲突）"
                    self._timeline(rec, "alert", msg, now)
                    changes.append(f"{h.ip} {msg}")
                elif not is_new and mac_is_new and old_host.mac:
                    self._timeline(rec, "info", f"补充 MAC 地址：{h.mac}", now)

                if is_new:
                    status_desc = "主动确认在线" if h.status == "up" else "被动线索（ARP 缓存，未主动验证在线）"
                    self._timeline(rec, "info", f"首次进入情报库（{label}；{status_desc}）", now)
                else:
                    if old_host.status == "neighbor" and merged.status == "up":
                        self._timeline(rec, "info", "已由被动邻居线索确认为在线设备", now)
                    if h.hostname and h.hostname != old_host.hostname:
                        self._timeline(rec, "info", f"主机名线索更新：{old_host.hostname or '—'} → {h.hostname}", now)
                    better_os = (
                        h.os_name
                        and "证据不足" not in h.os_name
                        and (
                            (h.os_accuracy is not None and (old_host.os_accuracy is None or h.os_accuracy > old_host.os_accuracy))
                            or (h.os_accuracy is None and old_host.os_accuracy is None and h.os_confidence >= old_host.os_confidence + 10 and h.os_name != old_host.os_name)
                        )
                    )
                    if better_os:
                        self._timeline(rec, "info", f"系统识别更新：{old_host.os_name or '未识别'} → {h.os_name}", now)

                # 端口状态时间戳更新（有界策略）：
                # 1) 开放端口始终写入/刷新为 open；
                # 2) closed 端口只更新“此前已存在于 port_states 中”的记录，绝不为从未开放过的端口新建 closed 条目；
                #    这样 1-65535 全端口扫描只会把“曾开放但本次关闭”的少量端口标记为 closed，而不是写入 65531 条垃圾状态。
                if po or (tested_ports_map and h.ip in tested_ports_map):
                    for p in h.ports:
                        pkey = str(p.port)
                        if p.state.startswith("open") or pkey in rec["port_states"]:
                            rec["port_states"][pkey] = {"state": p.state, "ts": now, "proto": p.protocol.lower()}
                    for op in h.open_ports():
                        rec["port_states"][str(op.port)] = {"state": "open", "ts": now, "proto": op.protocol.lower()}
                    if tested_ports_map and h.ip in tested_ports_map:
                        open_now_for_ip = {p.port for p in h.open_ports() if p.protocol.lower() == "tcp"}
                        tested_set = tested_ports_map[h.ip]
                        # 只遍历当前已有少量记录的 port_states，复杂度为 O(历史开放数) 而非 O(65535)
                        for k in list(rec["port_states"].keys()):
                            if k.isdigit() and int(k) in tested_set and int(k) not in open_now_for_ip:
                                rec["port_states"][k] = {
                                    "state": "closed",
                                    "ts": now,
                                    "proto": rec["port_states"][k].get("proto", "tcp"),
                                }
                        # 本轮确实测试过端口，即使没有新增 open 字段也应参与开放端口差异计算
                        po = True
                    self._prune_port_states(rec)
                    po = po or bool(tested_ports_map and h.ip in tested_ports_map)
                    after_open = set(self._current_open_ports(rec))
                    if not is_new:
                        added = sorted(after_open - before_open)
                        removed = sorted(before_open - after_open)
                        if added or removed:
                            parts = []
                            if added:
                                parts.append("新开放 " + ", ".join(f"{p}({SERVICE_DB.service_name(p) or '?'})" for p in added[:10]))
                            if removed:
                                parts.append("不再开放 " + ", ".join(str(p) for p in removed[:10]))
                            msg = "端口状态变化：" + "；".join(parts)
                            self._timeline(rec, "change", msg, now)
                            changes.append(f"{h.ip} {msg}")

                if snapshot:
                    self._append_snapshot(rec, label)
                elif is_new:
                    self._append_snapshot(rec, label, force=True)

            self._dirty_assets = True
            if save:
                self.save_throttled(min_interval=6.0)
        return changes

    def ingest_findings(self, findings: list[Finding], label: str = "漏洞扫描", save: bool = True) -> dict[str, int]:
        """按 uid 合并漏洞发现到持久化风险台账。

        状态生命周期规则：
        - 已存在且为 ignored：保持忽略不打扰用户（仍更新 last_seen）；
        - 已存在且为 resolved（标记已修复）而本次又扫到：视为“风险复现”，自动重置回 open 并记录时间线；
        - 跨工具 uid 相同的条目合并 tools 列表与 tool_evidence，升级交叉确认标记。
        """
        batch_start = time.time()
        new_count = 0
        updated_count = 0
        affected: dict[str, list[Finding]] = {}

        with self._lock:
            for f in findings:
                if not isinstance(f, Finding) or not f.host:
                    continue
                rec = self.records.get(f.host)
                if rec is None:
                    rec = self._new_record(f.host, batch_start)
                    rec["host"]["status"] = "up"
                    self.records[f.host] = rec
                    self._timeline(rec, "info", f"由漏洞扫描结果补充入库（{label}）", batch_start)

                if f.uid in self.findings:
                    existing = Finding.from_dict(self.findings[f.uid])
                    prev_cross = existing.cross_validated
                    prev_status = existing.status
                    existing.upsert_from(f)
                    if prev_status == "resolved":
                        # 标记已修复但再次扫到 -> 自动重开并提示复现
                        existing.status = "open"
                        self._timeline(rec, "alert", f"风险复查复现（之前已标记修复）：{existing.title}", batch_start)
                    if existing.cross_validated and not prev_cross:
                        self._timeline(rec, "risk", f"风险获多工具交叉确认（{' + '.join(existing.tools)}）：{existing.title}", batch_start)
                    self.findings[f.uid] = existing.to_dict()
                    updated_count += 1
                else:
                    f.first_seen = batch_start
                    f.last_seen = batch_start
                    self.findings[f.uid] = f.to_dict()
                    new_count += 1
                affected.setdefault(f.host, []).append(f)

            for ip, flist in affected.items():
                rec = self.records[ip]
                recent_new = [x for x in flist if x.uid in self.findings and self.findings[x.uid]["first_seen"] >= batch_start - 0.01]
                sev_c: Counter = Counter()
                for x in recent_new:
                    sev_c[x.severity] += 1
                if sev_c:
                    txt = "、".join(f"{SEVERITY_CN[k]} {v}" for k, v in sorted(sev_c.items(), key=lambda kv: -SEVERITY_ORDER[kv[0]]))
                    self._timeline(rec, "risk", f"{label}：新增独立风险 {len(recent_new)} 项（{txt}）", batch_start)
                self._append_snapshot(rec, label, force=True)

            self._dirty_findings = True
            self._dirty_assets = True
            if save:
                self.save_throttled(min_interval=3.0)

        return {
            "new": new_count,
            "updated": updated_count,
            "total_active": sum(1 for v in self.findings.values() if v.get("status") == "open"),
            "cross_validated": sum(1 for v in self.findings.values() if v.get("status") == "open" and len(v.get("tools", [])) >= 2),
        }

    # ---------------- 自动收集已有信息（本机上下文 + 历史报告文件） ----------------

    def ingest_local_context(self, inventory=None, oui=None) -> dict[str, Any]:
        """被动收集本机网络上下文（网卡、监听端口、ARP 缓存邻居）写入情报池。

        ARP 缓存中的条目只代表“最近与本机通信过”的被动线索，不直接证明当前存活，因此标记为非 up（被动邻居），
        与主动确认在线的主机严格区分。
        """
        inventory = inventory or self.inventory
        oui = oui or self.oui
        if inventory is None:
            return {"ok": False, "reason": "inventory 未初始化"}
        ifaces = inventory.get_interfaces(force_config=True)
        primary = inventory.primary_interface(ifaces)
        ctx = {
            "updated": time.time(),
            "primary_interface": primary.name if primary else "",
            "primary_ip": (primary.ipv4[0] if primary and primary.ipv4 else ""),
            "gateway": (primary.gateway if primary else ""),
            "interfaces": [i.to_dict() for i in ifaces],
        }

        local_hosts: list[HostInfo] = []
        import psutil

        listen_ports: set[int] = set()
        try:
            for c in psutil.net_connections(kind="tcp"):
                if c.status == "LISTEN" and c.laddr and 1 <= int(c.laddr[1]) <= 65535:
                    listen_ports.add(int(c.laddr[1]))
        except Exception:
            pass

        local_ips: set[str] = set()
        for iface in ifaces:
            for ip in iface.ipv4:
                if ip.startswith("127."):
                    continue
                local_ips.add(ip)
                h = HostInfo(ip=ip, mac=iface.mac, status="up", hostname="", sources=["本机接口"])
                for lp in sorted(listen_ports):
                    h.upsert_port(PortInfo(port=lp, protocol="tcp", state="open", service=SERVICE_DB.service_name(lp), source="baseline"))
                local_hosts.append(h)

        # 本机 ARP 缓存被动收集邻居线索（标为 neighbor，不冒充主动在线验证）
        _, arp_out, _ = run_capture(["arp", "-a"], timeout=6)
        arp_map = parse_arp_output(arp_out)
        neighbor_hosts: list[HostInfo] = []
        with self._lock:
            self.network_context = ctx
        for ip, mac in arp_map.items():
            if ip in local_ips:
                continue
            neighbor_hosts.append(HostInfo(ip=ip, mac=mac, vendor=(oui.label(mac) if oui else ""), status="neighbor", sources=["ARP 缓存邻居线索"]))

        self.ingest_hosts(local_hosts, kind="local_self", label="本机接口与监听端口自动收集", ports_observed=False, snapshot=False)
        # 已在线的设备只补 MAC 不改变状态；未知 IP 记为 neighbor 被动线索
        with self._lock:
            unknown_neighbors = [h for h in neighbor_hosts if h.ip not in self.records]
            known_neighbors = [h for h in neighbor_hosts if h.ip in self.records]
        self.ingest_hosts(known_neighbors, kind="arp_hint", label="本机 ARP 缓存 MAC 补充", ports_observed=False, snapshot=False)
        self.ingest_hosts(unknown_neighbors, kind="arp_neighbor", label="本机 ARP 缓存被动邻居线索", ports_observed=False, snapshot=False)

        self._dirty_assets = True
        self.flush()
        return {
            "ok": True,
            "self_ips": sorted(local_ips),
            "local_listen_ports": len(listen_ports),
            "arp_neighbors_total": len(arp_map),
            "new_passive_clues": len(unknown_neighbors),
            "primary_ip": ctx["primary_ip"],
            "gateway": ctx["gateway"],
        }

    def ingest_existing_reports(self, force: bool = False, progress_cb=None, cancel_event=None) -> dict[str, int]:
        """自动扫描应用历史报告目录（Nmap XML、OpenVAS XML、fscan JSON），增量导入未变文件。"""
        if not HISTORY_DIR.is_dir():
            return {"scanned_files": 0, "imported_files": 0, "skipped_files": 0, "new_findings": 0}
        files = sorted(
            [p for p in HISTORY_DIR.iterdir() if p.is_file() and p.suffix.lower() in (".xml", ".json")],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )[:200]

        imported_files = 0
        skipped_files = 0
        new_findings_total = 0

        for idx, p in enumerate(files):
            if cancel_event is not None and cancel_event.is_set():
                break
            try:
                mtime = p.stat().st_mtime
            except OSError:
                continue
            with self._lock:
                old_entry = self.source_files.get(str(p.resolve()))
                if not force and old_entry and abs(float(old_entry.get("mtime", 0)) - mtime) < 0.01:
                    skipped_files += 1
                    continue
            if progress_cb:
                progress_cb(int(idx / max(1, len(files)) * 95), f"正在扫描本地已有报告 {p.name}（{idx + 1}/{len(files)}）…")
            try:
                res = self.import_report_file(p, source_kind="auto_history", save=False)
                imported_files += 1
                new_findings_total += res.get("findings_ingested", 0)
            except Exception as exc:
                with self._lock:
                    self.source_files[str(p.resolve())] = {"mtime": mtime, "ts": time.time(), "kind": "unrecognized", "label": f"跳过（非扫描报告）：{str(exc)[:40]}", "path": str(p)}
                    self._dirty_assets = True

        with self._lock:
            self._dirty_assets = True
            self.flush()
        if progress_cb:
            progress_cb(100, f"本地已有报告收集完成：新导入/更新 {imported_files} 个文件，{skipped_files} 个未变化文件已自动跳过。")
        return {"scanned_files": len(files), "imported_files": imported_files, "skipped_files": skipped_files, "new_findings": new_findings_total}

    def import_report_file(self, path: str | Path, source_kind: str = "manual_import", save: bool = True) -> dict[str, Any]:
        """导入单个报告文件（Nmap XML / OpenVAS XML / fscan JSON），自动去重合并进情报池。"""
        p = Path(path).resolve()
        head_b = p.read_bytes()[:4096]
        head = head_b.decode("utf-8", errors="ignore")

        nmap_hosts: list[HostInfo] = []
        findings: list[Finding] = []
        kind_label = ""

        if "<nmaprun" in head:
            from .nmap_parse import parse_nmap_xml
            from .vuln_scan import extract_nse_findings_from_report

            rep = parse_nmap_xml(p, include_down=False)
            nmap_hosts = rep.hosts
            findings = extract_nse_findings_from_report(rep, "Nmap NSE")
            kind_label = f"Nmap XML（{p.name}，{len(nmap_hosts)} 台主机）"
        elif p.suffix.lower() == ".xml" and ("<report" in head or "nvt" in head.lower() or "<results" in head):
            findings, meta = parse_gvm_report_xml(p)
            seen: dict[str, HostInfo] = {}
            for f in findings:
                if f.host not in seen:
                    seen[f.host] = HostInfo(ip=f.host, status="up", sources=["OpenVAS XML"])
                if f.port:
                    seen[f.host].upsert_port(PortInfo(port=f.port, protocol=f.protocol, state="open", service=f.service))
            nmap_hosts = list(seen.values())
            kind_label = f"OpenVAS XML（{p.name}，导入 {meta['imported']} 条）"
        elif p.suffix.lower() == ".json":
            import json as _json

            data = _json.loads(p.read_text(encoding="utf-8"))
            if "summary" in data and any(k in data for k in ("ports", "services", "vulns")):
                from .vuln_scan import parse_fscan_report

                findings, nmap_hosts, fsum = parse_fscan_report(p)
                kind_label = f"fscan JSON（{p.name}，漏洞 {fsum.get('total_vulns', len(findings))}）"
            else:
                raise ValueError("不是 NetScope/fscan 可识别的扫描报告 JSON。")
        else:
            raise ValueError("无法识别的报告格式（支持 Nmap -oX XML、OpenVAS XML 报告、fscan JSON）。")

        # 注意：nmap_hosts 中 open_ports 为端口详情的部分记录，只有端口扫描类报告才更新端口开关状态
        hosts_with_ports = [h for h in nmap_hosts if h.ports]
        self.ingest_hosts(nmap_hosts, kind=source_kind, label=kind_label, ports_observed=bool(hosts_with_ports), snapshot=True, source_ref=str(p), save=save)
        fstats = self.ingest_findings(findings, label=kind_label[:50], save=save) if findings else {"new": 0, "updated": 0}

        try:
            mtime = p.stat().st_mtime
        except OSError:
            mtime = time.time()
        with self._lock:
            self.source_files[str(p)] = {
                "path": str(p), "mtime": mtime, "ts": time.time(),
                "kind": kind_label.split(" ")[0], "label": kind_label,
                "hosts": len(nmap_hosts), "findings": len(findings),
            }
            # 清理过旧的 source_files 条目（保留最近 300 条）
            if len(self.source_files) > 300:
                ordered = sorted(self.source_files.items(), key=lambda kv: kv[1].get("ts", 0), reverse=True)[:300]
                self.source_files = dict(ordered)
            self._dirty_assets = True
            if save:
                self.flush()
        return {"hosts_ingested": len(nmap_hosts), "findings_ingested": len(findings), "new_findings": fstats["new"], "label": kind_label, "path": str(p)}

    def import_folder(self, folder: str | Path, progress_cb=None) -> dict[str, int]:
        folder_p = Path(folder)
        candidates = sorted([p for p in folder_p.rglob("*") if p.is_file() and p.suffix.lower() in (".xml", ".json")])[:400]
        imported, failed, hosts_total, findings_total = 0, 0, 0, 0
        for idx, p in enumerate(candidates):
            if progress_cb:
                progress_cb(int(idx / max(1, len(candidates)) * 100), f"批量导入文件夹：{p.name} ({idx + 1}/{len(candidates)})")
            try:
                r = self.import_report_file(p, source_kind="folder_import", save=False)
                imported += 1
                hosts_total += r["hosts_ingested"]
                findings_total += r["findings_ingested"]
            except Exception:
                failed += 1
        self.flush()
        return {"total": len(candidates), "imported": imported, "skipped": failed, "hosts": hosts_total, "findings": findings_total}

    # ---------------- 状态与元数据操作 ----------------

    def set_finding_status(self, uid: str, status: str) -> bool:
        if status not in VALID_FINDING_STATUS:
            return False
        with self._lock:
            fd = self.findings.get(uid)
            if not fd:
                return False
            old_st = fd.get("status", "open")
            fd["status"] = status
            self.findings[uid] = fd
            rec = self.records.get(fd.get("host", ""))
            if rec is not None:
                cn = {"open": "重新打开（待处理）", "ignored": "已知风险/忽略", "resolved": "标记已修复"}[status]
                self._timeline(rec, "info", f"风险状态变更（{old_st} → {cn}）：{fd.get('title', '')[:90]}")
            self._dirty_findings = True
            self._dirty_assets = True
            self.flush()
        return True

    def update_host_note(self, ip: str, custom_name: str | None = None, note: str | None = None) -> bool:
        with self._lock:
            rec = self.records.get(ip)
            if rec is None:
                rec = self._new_record(ip)
                self.records[ip] = rec
            if custom_name is not None:
                rec["custom_name"] = str(custom_name).strip()[:80]
            if note is not None:
                rec["note"] = str(note).strip()[:2000]
            self._dirty_assets = True
            self.flush()
        return True

    def remove_findings(self, uids: list[str]) -> int:
        removed = 0
        with self._lock:
            for uid in uids:
                if uid in self.findings:
                    del self.findings[uid]
                    removed += 1
            if removed:
                self._dirty_findings = True
                self.flush()
        return removed

    def remove_hosts(self, ips: list[str]) -> int:
        removed = 0
        with self._lock:
            for ip in ips:
                if ip in self.records:
                    del self.records[ip]
                    removed += 1
            if removed:
                self._dirty_assets = True
                self.flush()
        return removed

    def clear_persistent_findings(self) -> None:
        with self._lock:
            self.findings.clear()
            self._dirty_findings = True
            self.flush()

    def clear_all_persistent(self) -> None:
        with self._lock:
            self.records.clear()
            self.findings.clear()
            self.source_files.clear()
            self.network_context = {}
            self._dirty_assets = True
            self._dirty_findings = True
            self.flush()

    # ---------------- 查询接口（返回拷贝，线程安全） ----------------

    def get_host_info(self, ip: str) -> HostInfo | None:
        with self._lock:
            rec = self.records.get(ip)
            return HostInfo.from_dict(copy.deepcopy(rec["host"])) if rec else None

    def get_host_full(self, ip: str) -> dict[str, Any]:
        with self._lock:
            rec = self.records.get(ip)
            if rec is None:
                return {}
            r = copy.deepcopy(rec)
            r["host_obj"] = HostInfo.from_dict(r["host"])
            r["current_open_ports"] = self._current_open_ports(rec)
            r["risk_counts"] = self.risk_counts_for_host(ip)
            r["findings_list"] = [Finding.from_dict(v) for v in self.findings.values() if v.get("host") == ip]
            r["findings_list"].sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.port))
            r["timeline"] = list(reversed(r.get("timeline", [])))
            r["snapshots"] = list(r.get("snapshots", []))
            r["mac_history"] = list(r.get("mac_history", []))
            return r

    def get_network_context(self) -> dict[str, Any]:
        """轻量获取本机网关与主网卡上下文（微秒级），供只需网关信息的界面使用，替代全库深拷贝的 analysis_summary()。"""

        with self._lock:
            ctx = self.network_context or {}
            return {
                "gateway": str(ctx.get("gateway", "") or ""),
                "primary_ip": str(ctx.get("primary_ip", "") or ""),
                "primary_interface": str(ctx.get("primary_interface", "") or ""),
            }

    def list_devices(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with self._lock:
            for ip, rec in self.records.items():
                h = HostInfo.from_dict(rec["host"])
                rcounts = self.risk_counts_for_host(ip, include_nonopen=False)
                ignored_n = sum(1 for fd in self.findings.values() if fd.get("host") == ip and fd.get("status") == "ignored")
                total_r = sum(rcounts.values())
                open_ports = self._current_open_ports(rec)  # 只计算一次并复用，避免重复扫描
                out.append({
                    "ip": ip,
                    "custom_name": rec.get("custom_name", ""),
                    "note": rec.get("note", ""),
                    "hostname": h.hostname,
                    "mac": h.mac,
                    "vendor": h.vendor,
                    "os_name": h.os_name,
                    "os_confidence_label": f"{h.os_accuracy}%" if h.os_accuracy is not None else (f"{h.os_confidence}%" if h.os_confidence else ""),
                    "device_type": h.device_type,
                    "status": h.status,
                    "open_ports": open_ports,
                    "open_count": len(open_ports),
                    "risk_counts": rcounts,
                    "risk_open": total_r,
                    "risk_high_crit": rcounts["critical"] + rcounts["high"],
                    "ignored_count": ignored_n,
                    "sources_count": len({s.get("label", "") for s in rec.get("sources", [])}),
                    "timeline_count": len(rec.get("timeline", [])),
                    "snapshots_count": len(rec.get("snapshots", [])),
                    "last_seen": rec.get("last_ingest_ts", 0),
                    "first_seen": rec.get("first_seen_ts", 0),
                })
        def _key(d):
            try:
                import ipaddress

                return (0, int(ipaddress.ip_address(d["ip"])))
            except ValueError:
                return (1, d["ip"])

        out.sort(key=_key)
        return out

    def list_findings(
        self,
        severity: str = "",
        status: str = "all",
        tool: str = "",
        query: str = "",
        host: str = "",
        cross_only: bool = False,
    ) -> list[Finding]:
        q = query.strip().lower()
        out: list[Finding] = []
        with self._lock:
            values = list(self.findings.values())
        for d in values:
            if severity and d.get("severity") != severity:
                continue
            if status != "all" and d.get("status") != status:
                continue
            if tool and tool not in (d.get("tools") or []):
                continue
            if host and d.get("host") != host:
                continue
            f = Finding.from_dict(d)
            if cross_only and not f.cross_validated:
                continue
            if q:
                hay = f"{f.host} {f.port} {f.title} {f.rule_id} {' '.join(f.cve_ids)} {' '.join(f.tools)} {f.description}".lower()
                if q not in hay:
                    continue
            out.append(f)
        out.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -float(f.last_seen)))
        return out

    def source_file_list(self) -> list[dict[str, Any]]:
        with self._lock:
            lst = list(self.source_files.values())
        lst.sort(key=lambda x: x.get("ts", 0), reverse=True)
        return lst

    # ---------------- 汇总分析与差异计算 ----------------

    def compare_ip_snapshots(self, ip: str) -> list[str]:
        """对比指定设备最近两份快照（snaps[-2] 与 snaps[-1]），输出开放端口增减、OS/MAC 变化与风险变化文字。"""

        with self._lock:
            rec = self.records.get(ip)
            if not rec:
                return ["该设备尚未进入情报库。"]
            snaps = copy.deepcopy(rec.get("snapshots", []))
        if len(snaps) < 2:
            return [f"当前只有 {len(snaps)} 份快照。再对该设备执行一次端口或深度扫描后，这里会自动对比前后差异（开放端口增减、OS 识别变化、风险数量变化）。"]
        a, b = snaps[-2], snaps[-1]
        lines = [f"对比快照：上一份 {time.strftime('%m-%d %H:%M:%S', time.localtime(a['ts']))}（{a.get('source', '')}）", f"          最新份 {time.strftime('%m-%d %H:%M:%S', time.localtime(b['ts']))}（{b.get('source', '')}）", ""]
        changed = False
        pa, pb = set(a.get("open_ports", [])), set(b.get("open_ports", []))
        if pb - pa:
            changed = True
            lines.append("新增开放端口：" + ", ".join(f"{p}({SERVICE_DB.service_name(p) or '?'})" for p in sorted(pb - pa)))
        if pa - pb:
            changed = True
            lines.append("不再开放的端口：" + ", ".join(str(p) for p in sorted(pa - pb)))
        for key, title in (("os", "操作系统识别"), ("hostname", "主机名"), ("mac", "MAC 地址")):
            if a.get(key) != b.get(key) and (a.get(key) or b.get(key)):
                changed = True
                lines.append(f"{title}变化：{a.get(key) or '—'} → {b.get(key) or '—'}")
        ra, rb = a.get("risk", {}), b.get("risk", {})
        rdiff = []
        for sev in ("critical", "high", "medium", "low", "info"):
            delta = rb.get(sev, 0) - ra.get(sev, 0)
            if delta:
                rdiff.append(f"{SEVERITY_CN[sev]} {'+' if delta > 0 else ''}{delta}")
        if rdiff:
            changed = True
            lines.append("未关闭风险数量变化：" + "、".join(rdiff))
        if not changed:
            lines.append("两次快照之间未检测到端口开放状态、OS 识别或风险数量变化。")
        return lines

    def analysis_summary(self) -> dict[str, Any]:
        """在锁内深拷贝快照后离线计算全局统计指标与中文洞察列表，供仪表盘/情报中心/报告共用（避免长时间持锁）。"""

        with self._lock:
            records_copy = copy.deepcopy(self.records)
            findings_copy = copy.deepcopy(self.findings)
            net_ctx = copy.deepcopy(self.network_context)
            src_files_copy = list(self.source_files.values())

        dev_total = len(records_copy)
        status_up = sum(1 for r in records_copy.values() if r.get("host", {}).get("status") == "up")
        passive_only = sum(1 for r in records_copy.values() if r.get("host", {}).get("status") != "up")
        with_mac = sum(1 for r in records_copy.values() if r.get("host", {}).get("mac"))
        rand_mac = sum(1 for r in records_copy.values() if is_locally_administered_mac(r.get("host", {}).get("mac", "")))
        named = sum(1 for r in records_copy.values() if r.get("custom_name"))

        port_counter: Counter = Counter()
        telnet_ips: list[str] = []
        ftp_ips: list[str] = []
        smb_ips: list[str] = []
        rdp_ips: list[str] = []
        http_ips: list[str] = []
        os_buckets = {"Windows": 0, "Linux/Unix": 0, "网络设备/嵌入式": 0, "打印机": 0, "未明确": 0}

        for ip, r in records_copy.items():
            st_ports = [int(k) for k, v in r.get("port_states", {}).items() if str(v.get("state", "")).startswith("open") and k.isdigit()]
            for p in st_ports:
                port_counter[p] += 1
            if 23 in st_ports:
                telnet_ips.append(ip)
            if 21 in st_ports:
                ftp_ips.append(ip)
            if 445 in st_ports or 139 in st_ports:
                smb_ips.append(ip)
            if 3389 in st_ports:
                rdp_ips.append(ip)
            if st_ports and set(st_ports) & {80, 443, 8080, 8443, 8000, 8888}:
                http_ips.append(ip)
            h = r.get("host", {})
            oname = f"{h.get('os_name', '')} {h.get('os_family', '')} {h.get('device_type', '')}".lower()
            if "windows" in oname or "win" in (h.get("os_family") or "").lower():
                os_buckets["Windows"] += 1
            elif any(k in oname for k in ("路由", "网络设备", "路由器", "嵌入式", "openwrt", "routeros")):
                os_buckets["网络设备/嵌入式"] += 1
            elif "打印" in oname or "printer" in oname:
                os_buckets["打印机"] += 1
            elif any(k in oname for k in ("linux", "unix", "macos", "darwin", "ubuntu")):
                os_buckets["Linux/Unix"] += 1
            else:
                os_buckets["未明确"] += 1

        top_ports = [{"port": p, "service": SERVICE_DB.service_name(p) or "未知服务", "count": c} for p, c in port_counter.most_common(12)]

        # 风险统计（活动 = status == open）
        active_f = [f for f in findings_copy.values() if f.get("status") == "open"]
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        cross_n = 0
        confirmed_n = 0
        tool_counter: Counter = Counter()
        title_counter: Counter = Counter()
        host_risk_score: dict[str, dict] = {}

        for f in active_f:
            sev = f.get("severity", "medium")
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
            tools = f.get("tools") or []
            if len(tools) >= 2:
                cross_n += 1
            for t in tools:
                tool_counter[t] += 1
            if "确认" in f.get("confidence", ""):
                confirmed_n += 1
            title_counter[f.get("title", "未命名")] += 1
            ip = f.get("host", "")
            hr = host_risk_score.setdefault(ip, {"ip": ip, "score": 0.0, "critical": 0, "high": 0, "total": 0})
            hr["total"] += 1
            weight = {"critical": 10, "high": 5, "medium": 2, "low": 0.5, "info": 0.1}.get(sev, 1)
            hr["score"] += weight
            if sev == "critical":
                hr["critical"] += 1
            elif sev == "high":
                hr["high"] += 1

        top_risk_hosts = sorted(host_risk_score.values(), key=lambda x: x["score"], reverse=True)[:6]
        for hr in top_risk_hosts:
            rec = records_copy.get(hr["ip"], {})
            hr["label"] = rec.get("custom_name") or rec.get("host", {}).get("hostname") or ""
        ignored_n = sum(1 for f in findings_copy.values() if f.get("status") == "ignored")
        resolved_n = sum(1 for f in findings_copy.values() if f.get("status") == "resolved")

        # 全局近期时间线
        all_events: list[dict] = []
        for ip, r in records_copy.items():
            for ev in r.get("timeline", [])[-35:]:
                all_events.append({"ip": ip, "label": r.get("custom_name", ""), **ev})
        all_events.sort(key=lambda e: e.get("ts", 0), reverse=True)
        recent_events = all_events[:80]

        # 生成具体中文分析洞察（引用真实数字和示例 IP）
        insights: list[str] = []
        if dev_total:
            insights.append(f"资产汇聚概况：情报库共收录 {dev_total} 台设备记录，其中 {status_up} 台已主动确认在线，{passive_only} 台来自 ARP 缓存等被动邻居线索（尚未主动验证存活）；{named} 台已设置自定义名称。")
        gw = net_ctx.get("gateway", "")
        gw_rec = records_copy.get(gw, {}) if gw else {}
        gw_h = gw_rec.get("host", {})
        if gw:
            insights.append(
                f"默认网关上下文：网关 {gw} 已知厂商为「{gw_h.get('vendor') or '待识别'}」，MAC {gw_h.get('mac') or '未知'}，"
                f"当前记录开放端口 {len([1 for v in gw_rec.get('port_states', {}).values() if str(v.get('state', '')).startswith('open')])} 个。"
            )
        if rand_mac:
            examples = [ip for ip, r in records_copy.items() if is_locally_administered_mac(r.get("host", {}).get("mac", ""))][:5]
            insights.append(f"随机化 MAC 特征：{rand_mac} 台设备使用本地管理/随机 MAC（如 {'、'.join(examples)}），典型对应手机、平板或开启“随机硬件地址”隐私功能的电脑，不能仅凭 MAC 尾缀识别品牌。")
        if active_f:
            cross_txt = f"，其中 {cross_n} 项已获得 2 个及以上独立工具交叉命中（可信度更高）" if cross_n else "（目前主要由单一工具报告，建议对高危项开启多工具联合复扫）"
            insights.append(f"风险台账归并结果：跨工具去重后共有 {len(active_f)} 项处于“待处理/活动”状态的独立风险，{cross_txt}；另有主动验证类高置信项 {confirmed_n} 项。")
            if sev_counts["critical"] or sev_counts["high"]:
                hc_hosts = [hr for hr in top_risk_hosts if hr["critical"] or hr["high"]][:3]
                desc_h = "；".join(f"{h['ip']}{('(' + h['label'] + ')') if h['label'] else ''}（严重 {h['critical']} / 高危 {h['high']}）" for h in hc_hosts)
                insights.append(f"优先处置建议：当前活动风险含严重 {sev_counts['critical']} 项、高危 {sev_counts['high']} 项，按风险密度建议优先排查 {desc_h}。")
        if telnet_ips or ftp_ips:
            parts = []
            if telnet_ips:
                parts.append(f"Telnet(23) 明文远程管理：{len(telnet_ips)} 台（{'、'.join(telnet_ips[:5])}）")
            if ftp_ips:
                parts.append(f"FTP(21) 明文文件传输：{len(ftp_ips)} 台（{'、'.join(ftp_ips[:5])}）")
            insights.append("明文协议暴露面：" + "；".join(parts) + "。建议优先迁移到 SSH/SFTP 并限制管理源地址。")
        internal_exposure = []
        if smb_ips:
            internal_exposure.append(f"SMB(139/445) {len(smb_ips)} 台")
        if rdp_ips:
            internal_exposure.append(f"RDP(3389) {len(rdp_ips)} 台")
        if internal_exposure:
            insights.append("内网横向移动面参考：" + "、".join(internal_exposure) + "。这类端口在办公/家庭内网常见于 Windows 设备，建议启用主机防火墙限制非必要互访并及时安装补丁。")
        if recent_events:
            changes_only = [e for e in recent_events if e.get("kind") in ("change", "alert")][:3]
            if changes_only:
                sample = "；".join(f"{e['ip']} {e['text'][:40]}" for e in changes_only)
                insights.append(f"近期资产变化：情报池记录了 {sum(1 for e in all_events if e.get('kind') in ('change', 'alert'))} 条端口或 MAC 变化事件，最近包括：{sample}。")
            else:
                insights.append("近期变化追踪：暂未检测到两次快照之间的端口/MAC 变动。再次扫描后会自动对比前后快照并把差异写入时间线。")
        if not insights:
            insights.append("情报库尚未积累数据。系统已默认开启自动收集：运行内网扫描、端口扫描、Nmap 或漏洞扫描后，结果会自动汇入本分析页。")

        os_text = {k: v for k, v in os_buckets.items() if v > 0}
        return {
            "devices_total": dev_total,
            "online_confirmed": status_up,
            "passive_clues": passive_only,
            "with_mac": with_mac,
            "random_mac": rand_mac,
            "custom_named": named,
            "unique_open_ports": len(port_counter),
            "total_open_port_bindings": sum(port_counter.values()),
            "top_ports": top_ports,
            "os_buckets": os_text,
            "telnet_count": len(telnet_ips),
            "ftp_count": len(ftp_ips),
            "smb_count": len(smb_ips),
            "rdp_count": len(rdp_ips),
            "http_host_count": len(http_ips),
            "findings_active": len(active_f),
            "findings_by_severity": sev_counts,
            "findings_cross_validated": cross_n,
            "findings_confirmed_active": confirmed_n,
            "findings_ignored": ignored_n,
            "findings_resolved": resolved_n,
            "findings_by_tool": dict(tool_counter.most_common()),
            "top_vuln_titles": [{"title": t, "count": c} for t, c in title_counter.most_common(8)],
            "top_risk_hosts": top_risk_hosts,
            "source_files_count": len(src_files_copy),
            "source_files_matched": sum(1 for s in src_files_copy if s.get("kind") != "unrecognized"),
            "recent_events": recent_events,
            "insights": insights,
            "network_context": {"gateway": net_ctx.get("gateway", ""), "primary_ip": net_ctx.get("primary_ip", ""), "primary_interface": net_ctx.get("primary_interface", "")},
        }

    def device_count_findings(self, ip: str) -> list[Finding]:
        return self.list_findings(host=ip, status="all")

    def record_manual_snapshot(self, ip: str, label: str = "手动基准快照") -> bool:
        """用户手动记录一份基准快照（绕过自动节流限制强制保存）并立即落盘，返回是否成功。"""

        with self._lock:
            rec = self.records.get(ip)
            if rec is None:
                return False
            self._append_snapshot(rec, label, force=True)
            self._timeline(rec, "info", f"记录一份{label}")
            self._dirty_assets = True
            self.flush()
        return True

    def all_timeline_events(self, limit: int = 300) -> list[dict[str, Any]]:
        out: list[dict] = []
        with self._lock:
            for ip, r in self.records.items():
                for ev in r.get("timeline", [])[-80:]:
                    out.append({"ip": ip, "label": r.get("custom_name", ""), **ev})
        out.sort(key=lambda e: e.get("ts", 0), reverse=True)
        return out[:limit]
