**English** | [简体中文](README.zh-CN.md)

# NetScope — Windows Network Analysis Workbench

NetScope is a Windows desktop (PySide6 / Qt) network analysis and security
assessment workbench. It combines a live view of local connections and
interfaces, LAN host discovery (MAC / vendor / OS / open ports), a port scanner,
a Nmap workbench, multi-tool vulnerability scanning (Nmap NSE + Nuclei + fscan +
native baseline audit + OpenVAS/GMP), a persistent "intel" pool that aggregates
every result into one place, and an interactive CLI toolbox.

It ships with a dark, task-focused UI and supports **two UI languages**:
简体中文 (`zh-CN`) and English (`en-US`), switchable at runtime without restart.

[![License: GPL-2.0](https://img.shields.io/badge/license-GPL--2.0-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-lightgrey)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)

## Features

- **Dashboard / live local state**: connection count, interfaces, traffic,
  current risks at a glance.
- **Intel hub**: automatically ingests reports from every scan (hosts, ports,
  risks, snapshots, timeline), de-duplicates across tools, and exports
  HTML / JSON / CSV.
- **LAN host discovery**: multi-source (Nmap ARP, Ping TTL, TCP ping, NetBIOS,
  SSDP, mDNS, DNS) with MAC / vendor / OS inference.
- **Device analysis console**: per-device deep profile, port baseline, snapshots
  diff, evidence chain and one-click deep analysis.
- **Port scanner**: TCP connect scan with concurrency control and service
  identification.
- **Multi-tool vulnerability scan**: Nmap NSE (safe categories), Nuclei, fscan
  (brute-force/write options forced off), native baseline audit
  (Redis/Memcached/Docker/ES/ZooKeeper/TLS/HTTP headers), OpenVAS GMP / XML import.
- **Nmap workbench**: visual parameter building, 9 presets, NSE script browser,
  live colored output, structured XML results.
- **CLI toolbox**: Ping / Tracert / Pathping / Nslookup / Curl / Test-NetConnection
  / Ipconfig / ARP / Netstat etc. with safe command previews.
- **Settings & diagnostics**: tool detection and independent updates, Npcap status
  and install guide, OUI database, language switch, default parameters.

## Download

Get the latest portable build from the [Releases](../../releases) page:

- `NetScope-vX.Y.Z-win64-bundled-Nmap.zip` — extract and run `NetScope.exe`
  (no Python install needed).

The portable package bundles **Nmap**, **Nuclei** (with official templates) and
**fscan** as external tools. **Npcap is not bundled** (see below).

### Npcap (optional, install it yourself)

Npcap is a third-party Windows packet capture driver. Its free license does **not**
allow redistribution with other software, so NetScope does not include the Npcap
installer. If you need ARP / SYN / OS detection, download and install Npcap
yourself from the official page: <https://npcap.com/#download>.

Without Npcap, Connect-mode port scans, local connection listing, vulnerability
scanning (HTTP/TLS/Nuclei/fscan) and most other features still work.

## Third-party tools (not written by this project's author)

NetScope is only a GUI and orchestration layer. The tools below are **independent
third-party programs**, not written by the NetScope author. NetScope invokes them
as external processes and parses their output. Their binaries, source code and
trademarks belong to their owners, and **you must follow their own licenses**:

| Tool | Author | License | Home |
| --- | --- | --- | --- |
| Nmap | Nmap Project / Nmap Software LLC | Nmap Public Source License (NPSL) | <https://nmap.org/> |
| Nuclei | ProjectDiscovery | MIT | <https://github.com/projectdiscovery/nuclei> |
| fscan | shadow1ng | MIT | <https://github.com/shadow1ng/fscan> |
| Npcap | Nmap Software LLC | Npcap License (free, no redistribution) | <https://npcap.com/> |

- **Nmap / NPSL**: Nmap is licensed under the Nmap Public Source License. NPSL
  forbids using Nmap inside proprietary commercial products; commercial embedding
  requires an Nmap OEM license (<https://nmap.org/oem/>). NetScope's complete
  source code is available in this repository and attached to each release so
  that anyone who receives a binary containing Nmap can get the source free of
  charge, as required by the NPSL/GPLv2.
- **Npcap**: free edition does not permit redistribution — that is why it is not
  bundled.
- **Nuclei / fscan**: MIT-licensed open-source scanners; their license files are
  included with the bundled binaries.

Full details are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Tool detection and independent updates

NetScope automatically **detects** locally available Nmap / Nuclei / fscan when
it starts (from: custom path → `%APPDATA%\NetScope\tools\` → bundled/portable
directory → system `PATH`). Open **Settings & Diagnostics → Third-party tool
detection and independent updates** to:

- **Re-detect tools** — show source (Bundled / Updated (user) / Installed /
  System PATH / Not found), current version and executable path.
- **Check for updates** — query each tool's official latest release.
- **Update selected** — download the official release for Nuclei or fscan from
  GitHub, verify it against the official checksums (SHA-256), and install it to
  `%APPDATA%\NetScope\tools\<tool>\` (the updated version takes priority over
  the bundled one). Nmap only ships an official Windows installer, so the
  button opens the official Nmap download page instead.
- **Open official Npcap download page** — since Npcap cannot be bundled.

## Running from source

Requirements: Windows 10/11 x64, Python 3.10+ (recommended 3.13).

```bat
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python main.py
```

Or use `run_netscope.bat` (no console) / `run_console.bat` (with console log);
they create `.venv` and install dependencies on first run.

### UI language

- Switch at runtime in **Settings & Diagnostics → Language / 界面语言**.
- Start with a specific language: `NetScope.exe --lang en-US` (or `--lang zh-CN`),
  or set the environment variable `NETSCOPE_LANG`.
- Default: follows the Windows UI language (Chinese → `zh-CN`, otherwise `en-US`).

### Tests and self-check

```bat
.venv\Scripts\python -m pytest tests\ -q
.venv\Scripts\python main.py --self-check
.venv\Scripts\python main.py --lang en-US --self-check
```

### Building the portable package

Place Nmap installed locally (or a portable copy in `bundled_nmap\`), optionally
run `tools/setup_nuclei.py`, `tools/setup_fscan.py`,
`tools/setup_nuclei_templates.py` to fetch the third-party tools into
`vendor_tools\` (each verifies official checksums), then:

```bat
.venv\Scripts\python tools\build_package.py
```

The build produces `dist\NetScope\` and a portable ZIP. **No Npcap installer is
included** in the output (by design, per its license).

## Legal / authorized use

This tool is intended for network administration and authorized security
testing only. You must have permission before scanning any network or host. The
author is not liable for any direct or indirect damage caused by using or
misusing this software or any third-party tool.

## License

NetScope's original source code is licensed under **GPL-2.0** (see [`LICENSE`](LICENSE)
and [`LICENSE-GPL-2.0.txt`](LICENSE-GPL-2.0.txt)). Third-party components keep
their own licenses — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

---

[简体中文版本 →](README.zh-CN.md)
