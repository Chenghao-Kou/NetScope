# Third-Party Notices / 第三方工具与许可声明

**English** | [简体中文](#中文说明)

NetScope is a GUI front-end and orchestration layer. It is **not** the author of the
third-party tools below. These tools are separate programs written by their own
authors. NetScope only runs them as external processes and parses their output.
Their binaries, source code and trademarks belong to their respective owners. If
you use, redistribute, or combine them, you must comply with their own licenses.

| Tool | Author / Owner | License | Homepage |
| --- | --- | --- | --- |
| **Nmap** | Nmap Project / Nmap Software LLC | Nmap Public Source License (NPSL, based on GPLv2) | https://nmap.org/ |
| **Nuclei** (+ nuclei-templates) | ProjectDiscovery | MIT License | https://github.com/projectdiscovery/nuclei |
| **fscan** | shadow1ng | MIT License | https://github.com/shadow1ng/fscan |
| **Npcap** | Nmap Software LLC (Nmap Project) | Npcap License (free edition; **not redistributable**) | https://npcap.com/ |

> The GUI toolkit **PySide6 / Qt** (LGPL-3.0 / GPL), **psutil** (BSD),
> **Scapy** (GPL-2.0) and **python-gvm / lxml** are also third-party libraries.
> Their own license files apply.

## 1. Nmap — Nmap Public Source License (NPSL)

- Nmap is copyright by Nmap Software LLC and is published under the Nmap Public
  Source License (https://nmap.org/npsl/), which is based on GPLv2 with additional
  terms. The original `LICENSE` file of Nmap is included next to the bundled
  `nmap.exe` (`nmap/LICENSE`, `nmap/3rd-party-licenses.txt`, `nmap/licenses/`).
- The NPSL **forbids** distributing Nmap inside proprietary commercial products
  or appliances. Commercial embedding requires an Nmap OEM license from the Nmap
  Project (https://nmap.org/oem/).
- This project provides its complete corresponding source code (this repository,
  and the source archives attached to each GitHub Release) free of charge, so any
  recipient of a binary that includes Nmap can obtain the source. No additional
  restrictions are added.
- Nmap's official Windows builds include Npcap and **may not be redistributed
  without special permission** (NPSL section 10). If you redistribute the
  portable package, make sure you comply with NPSL.

## 2. Npcap — not bundled

- Npcap is a Windows packet capture driver/library by the Nmap Project.
- The free edition of Npcap **does not allow redistribution** with other
  software ("Npcap ... may not be redistributed or used in other software
  without special permission from the Nmap Project", see
  https://npcap.com/license).
- Therefore **NetScope does not bundle or redistribute the Npcap installer**.
  Download and install Npcap yourself from the official page
  (https://npcap.com/#download); the free license allows installation on up to
  5 systems (copies used solely with Nmap or Wireshark are not counted).
- Without Npcap, NetScope's Connect-mode scans, local connection listing and
  other basic features still work; only ARP/SYN/OS detection and raw-packet
  features are limited.

## 3. Nuclei — MIT

- Nuclei is an independent vulnerability scanner by ProjectDiscovery, released
  under the MIT License. The official `nuclei-templates` library is also MIT.
- The MIT license text is included with the bundled binary
  (`tools/nuclei/LICENSE.md`). You may use Nuclei's built-in updater or
  NetScope's "Check for updates / Update selected" to download official
  releases from GitHub (verified against the official checksums).

## 4. fscan — MIT

- fscan is an independent intranet scanner by shadow1ng, released under the MIT
  License. Its license text is included (`tools/fscan/LICENSE.txt`).
- Use it only on systems you are authorized to test. When NetScope invokes fscan
  it forces `-nobr -noredis` and blocks brute-force/write options; you remain
  responsible for complying with the law.

## 5. Legal / authorized-use notice

NetScope and the third-party tools are provided for **network management and
authorized security testing only**. You must obtain authorization before scanning
any network or host. The authors are not liable for direct or indirect damage
caused by using or misusing the software.

---

## 中文说明

**简体中文** | [English](#third-party-notices--第三方工具与许可声明)

NetScope 只是一个图形界面与扫描编排层，**不是下列第三方工具的作者**。这些工具由各自作者独立开发，
NetScope 仅以外部进程方式调用它们并解析其输出；其二进制、源代码与商标归各自所有者。使用、再分发或
组合使用这些工具时，必须遵守各自许可协议。

| 工具 | 作者 / 所有者 | 许可协议 | 主页 |
| --- | --- | --- | --- |
| **Nmap** | Nmap Project / Nmap Software LLC | Nmap Public Source License (NPSL，基于 GPLv2) | https://nmap.org/ |
| **Nuclei**（含 nuclei-templates） | ProjectDiscovery | MIT 许可证 | https://github.com/projectdiscovery/nuclei |
| **fscan** | shadow1ng | MIT 许可证 | https://github.com/shadow1ng/fscan |
| **Npcap** | Nmap Software LLC（Nmap Project） | Npcap License（免费版，**禁止再分发**） | https://npcap.com/ |

### Npcap 为什么不内置安装器

Npcap 免费许可证明确写有 “may not be redistributed or used in other software without
special permission from the Nmap Project”（https://npcap.com/license）。因此 NetScope
**不打包、不再分发 Npcap 安装器**，请自行从官网 https://npcap.com/#download 下载安装
（免费许可允许装在最多 5 台系统上）。未安装 Npcap 时，Connect 方式扫描、本机连接查看等基础功能
仍可用，仅 ARP/SYN/OS 识别等功能受限。软件中【设置与诊断 → 打开 Npcap 官方下载页】可直接跳转。

### Nmap 许可要点

Nmap 版权归 Nmap Software LLC 所有，遵循 Nmap Public Source License（https://nmap.org/npsl/）。
NPSL **禁止**把 Nmap 用于闭源商业产品或设备；商业集成需向 Nmap Project 申请 OEM 许可
（https://nmap.org/oem/）。NPSL 第 3 节认为“专门用于执行 Nmap 并解析其结果的软件”在随 Nmap 一起
分发时属于 Nmap 的衍生作品，因此本项目公开完整源码（本仓库 + 每个 Release 附带的对应源码包），
供任何拿到二进制的人免费获取，且不附加额外限制。NPSL 第 10 节规定官方 Windows 构建（含 Npcap）
未经特别许可不得再分发；若你要再分发便携包，请自行确认符合 NPSL。

### 其他第三方组件

界面基于 **PySide6 / Qt**（LGPL-3.0 / GPL），系统信息采集使用 **psutil**（BSD），
可选 ARP 补测使用 **Scapy**（GPL-2.0），OpenVAS/GVM 连接使用 **python-gvm**（GPL-3.0），
XML 解析使用 **lxml**（BSD）。这些均为独立第三方库，遵循各自许可。

### 合法使用声明

本软件及第三方工具仅用于**网络管理与获得授权的安全测试**。对任何网络或主机进行扫描前，你
必须先取得所有者授权。作者不对因使用或滥用本软件造成的直接或间接损失负责。
