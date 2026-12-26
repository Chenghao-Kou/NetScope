from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from netscope.models import PortInfo
from netscope.nmap_runner import load_nse_catalog
from netscope.oui import OUIDatabase
from netscope.utils import find_nmap
from netscope.vuln_scan import (
    VulnScanOptions,
    find_fscan,
    find_nuclei,
    get_safe_nse_vuln_scripts,
    get_nuclei_templates_status,
    run_multi_vuln_scan,
)


def main() -> None:
    nmap = find_nmap()
    nexe = find_nuclei()
    fexe = find_fscan()
    tdir, tcount = get_nuclei_templates_status()
    print("nmap:", nmap)
    print("nuclei:", nexe)
    print("nuclei templates:", tdir, tcount)
    print("fscan:", fexe)
    nse_scripts = get_safe_nse_vuln_scripts(nmap)
    print("safe NSE count:", len(nse_scripts), "has vulners?", "vulners" in nse_scripts)

    gw = "192.168.0.1"
    ports = {gw: [22, 25, 53, 80, 443, 445, 3389]}
    port_objs = {gw: [PortInfo(port=p, state="open", service="http" if p == 80 else "", source="connect") for p in ports[gw]]}

    options = VulnScanOptions(
        use_nse=True,
        use_baseline=True,
        use_nuclei=True,
        use_fscan=True,
        use_vulners=False,
        nuclei_profile="auto",
        nuclei_rate_limit=80,
        nuclei_timeout_sec=4,
        nmap_path=nmap,
        nuclei_path=nexe,
        fscan_path=fexe,
    )
    events: list = []
    eng_status: dict = {}

    def on_f(f) -> None:
        events.append((f.uid, f.title, list(f.tools), f.severity, f.port))

    def on_eng(k, p, st, m) -> None:
        eng_status[k] = (p, st, m)
        print(f"  [engine {k}] {p}% {st} :: {m[:110]}", flush=True)

    t0 = time.time()
    res = run_multi_vuln_scan(
        ports, options,
        progress_cb=lambda p, m: print(f"[overall {p}%] {m}", flush=True),
        on_finding=on_f, on_engine_status=on_eng,
    )
    print(f"\n=== 结果耗时 {time.time() - t0:.1f}s ===")
    print("原始命中:", res.raw_finding_count, "归并后:", len(res.findings))
    for f in res.findings:
        print(f"  [{f.severity}] {f.ip if hasattr(f,'ip') else f.host}:{f.port} {f.title[:60]} | tools={f.tools} cross={f.cross_validated} conf={f.confidence}")
    for h in res.enriched_hosts:
        print("  enriched host:", h.ip, [(p.port, p.service, p.version_text[:30]) for p in h.ports if p.state.startswith("open")])


if __name__ == "__main__":
    main()
