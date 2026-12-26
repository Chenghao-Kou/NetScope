"""用真实 65,535 端口记录测量各情报操作耗时（只读，不写用户数据）。"""
from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netscope.intel import IntelEngine
from netscope.models import HostInfo, PortInfo
from netscope.ports import SERVICE_DB

src = Path(os.path.expandvars(r"%APPDATA%\NetScope\intel_assets.json"))
tmp_dir = Path(tempfile.mkdtemp(prefix="ns_bench_"))
(tmp_dir / "intel_assets.json").write_bytes(src.read_bytes())

eng = IntelEngine(storage_dir=tmp_dir)
ip = "192.168.0.102"

def bench(label, fn, n=3):
    t0 = time.perf_counter()
    for _ in range(n):
        fn()
    ms = (time.perf_counter() - t0) / n * 1000
    print(f"{label:55s}: {ms:8.1f} ms/次")
    return ms

bench("get_host_full (含 deepcopy 65535 个端口状态)", lambda: eng.get_host_full(ip))
bench("analysis_summary (含 deepcopy 全部 records)", lambda: eng.analysis_summary())
bench("list_devices (遍历全部 port_states x2)", lambda: eng.list_devices())
bench("flush (锁内 json.dumps 7MB + 写盘)", lambda: (setattr(eng, "_dirty_assets", True), eng.flush()))

rec = eng.records[ip]
h = HostInfo.from_dict(rec["host"])

def ports_tab_sim():
    plist = sorted(h.ports, key=lambda p: (p.port, p.protocol))
    known_nums = {p.port for p in plist}
    pst = rec.get("port_states", {})
    for ps_k in pst.keys():
        if ps_k.isdigit() and int(ps_k) not in known_nums:
            plist.append(PortInfo(port=int(ps_k), protocol="tcp", state=pst[ps_k]["state"], service=SERVICE_DB.service_name(int(ps_k))))
    open_set = set(eng._current_open_ports(rec))
    rows = []
    for p in plist:
        is_open = (p.port in open_set)
        if True and not is_open:  # only_open = True
            continue
        rows.append([p.port, p.service])
    return rows

bench("_load_ports_tab 核心循环 (构造 65531 个 PortInfo)", ports_tab_sim)

def ingest_sim():
    tested = {ip: set(range(1, 65536))}
    eng.ingest_hosts([h], kind="portscan", label="端口扫描器扫描", ports_observed=True, snapshot=True, tested_ports_map=tested, save=False)

bench("ingest_hosts 带 65535 tested_ports (锁内循环写)", ingest_sim, n=2)

def load_device_sim():
    full = eng.get_host_full(ip)
    net_ctx = eng.analysis_summary().get("network_context", {})
    ports_tab_sim()
    eng.compare_ip_snapshots(ip)
    full2 = eng.get_host_full(ip)
    full3 = eng.get_host_full(ip)
    return full, net_ctx, full2, full3

bench("设备分析台单次 load_device() 核心数据开销估算", load_device_sim, n=3)
print("total JSON dump bytes:", len(json.dumps({"records": eng.records, "source_files": eng.source_files, "network_context": eng.network_context}, ensure_ascii=False, indent=1)))
