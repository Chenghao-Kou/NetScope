[English](README.md) | **简体中文**

# NetScope —— Windows 网络分析工作台

NetScope 是一款 Windows 桌面端（PySide6 / Qt）网络分析与安全评估工作台，集成了：本机连接与网卡实时查看、
内网主机发现（MAC / 厂商 / 操作系统 / 开放端口）、端口扫描、Nmap 可视化工作台、多工具漏洞扫描
（Nmap NSE + Nuclei + fscan + 原生基线审计 + OpenVAS/GMP）、把所有结果自动汇总到一处的持久化“情报池”，
以及命令行工具箱。

界面为深色任务导向风格，支持 **中文（zh-CN）与英文（en-US）双语**，可在运行时切换、无需重启。

[![License: GPL-2.0](https://img.shields.io/badge/license-GPL--2.0-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-lightgrey)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)

> 英文版默认 README：[`README.md`](README.md)

## 功能特性

- **总览仪表盘**：连接数、网卡接口、流量与当前风险一目了然。
- **情报汇总中心**：自动收纳每次扫描的资产、端口、风险、快照与时间线，跨工具去重合并，支持导出
  HTML / JSON / CSV。
- **内网主机发现**：多源发现（Nmap ARP、Ping TTL、TCP Ping、NetBIOS、SSDP、mDNS、DNS），识别
  MAC / 厂商 / 操作系统。
- **设备分析台**：单设备深度画像、端口基线、快照对比、证据链与一键深度分析。
- **端口扫描器**：TCP Connect 扫描，支持并发控制与服务识别。
- **多工具漏洞扫描**：Nmap NSE（安全类别）、Nuclei、fscan（强制关闭爆破/写入类参数）、原生基线审计
  （Redis/Memcached/Docker/ES/ZooKeeper/TLS/HTTP 响应头）、OpenVAS GMP / XML 导入。
- **Nmap 工作台**：可视化拼装参数、9 套预设、NSE 脚本浏览器、实时彩色输出、结构化 XML 结果。
- **命令行工具箱**：Ping / Tracert / Pathping / Nslookup / Curl / Test-NetConnection / Ipconfig / ARP /
  Netstat 等，带安全命令预览。
- **设置与诊断**：第三方工具检测与独立更新、Npcap 状态与安装引导、OUI 厂商库、语言切换、默认参数。

## 下载

从 [Releases](../../releases) 页面获取最新便携版：

- `NetScope-vX.Y.Z-win64-bundled-Nmap.zip` —— 解压后双击 `NetScope.exe` 即可（无需安装 Python）。

便携包内置了 **Nmap**、**Nuclei**（含官方模板）与 **fscan** 三个外部工具。**Npcap 不随包附带**（见下）。

### Npcap（可选，需自行下载安装）

Npcap 是第三方 Windows 抓包驱动。其免费许可证**不允许**随其他软件再分发，因此 NetScope 不附带
Npcap 安装器。如需 ARP / SYN / OS 识别，请从官网自行下载安装：<https://npcap.com/#download>。

未安装 Npcap 时，Connect 方式端口扫描、本机连接查看、漏洞扫描（HTTP/TLS/Nuclei/fscan）等大部分功能
仍可正常使用。

## 第三方工具声明（均非本项目作者编写）

NetScope 仅是一个图形界面与扫描编排层。下列工具都是**独立第三方程序，不是 NetScope 作者编写的**。
NetScope 只把它们当作外部进程调用并解析输出；其二进制、源代码与商标归各自所有者，**使用时必须遵守
各自的许可条款**：

| 工具 | 作者 | 许可协议 | 主页 |
| --- | --- | --- | --- |
| Nmap | Nmap Project / Nmap Software LLC | Nmap Public Source License（NPSL） | <https://nmap.org/> |
| Nuclei | ProjectDiscovery | MIT | <https://github.com/projectdiscovery/nuclei> |
| fscan | shadow1ng | MIT | <https://github.com/shadow1ng/fscan> |
| Npcap | Nmap Software LLC | Npcap License（免费版，禁止再分发） | <https://npcap.com/> |

- **Nmap / NPSL**：Nmap 采用 Nmap Public Source License，禁止把 Nmap 用于闭源商业产品；商业集成需向
  Nmap Project 申请 OEM 许可（<https://nmap.org/oem/>）。NetScope 的完整源码公开在本仓库并随每个
  Release 附带源码包，任何拿到二进制的人都能免费获得源码，满足 NPSL/GPLv2 的要求。
- **Npcap**：免费版不允许再分发，这是它不随包附带的原因。
- **Nuclei / fscan**：MIT 许可的开源扫描器，随包附带其许可文件。

完整说明见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

## 工具自动检测与独立更新

NetScope 启动时会**自动检测**本机可用的 Nmap / Nuclei / fscan（来源优先级：自定义路径 →
`%APPDATA%\NetScope\tools\` → 随包/便携目录 → 系统 `PATH`）。在
【设置与诊断 → 第三方工具检测与独立更新】中可以：

- **重新检测工具**：显示每个工具的来源（随包内置 / 独立更新版 / 系统安装 / 系统 PATH / 未找到）、
  当前版本与可执行文件路径。
- **检查官方更新**：查询各工具官方最新版本。
- **更新所选工具**：从 GitHub 官方 Release 下载 Nuclei 或 fscan，用官方校验和（SHA-256）校验后
  安装到 `%APPDATA%\NetScope\tools\<工具>\`（更新版优先于随包版本生效）。Nmap 官方 Windows 版只提供
  安装程序，该按钮会打开官方下载页。
- **打开 Npcap 官方下载页**：Npcap 不可随包再分发，仅提供官网入口。

## 源码运行

要求：Windows 10/11 x64，Python 3.10+（推荐 3.13）。

```bat
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python main.py
```

也可以直接双击 `run_netscope.bat`（无控制台）或 `run_console.bat`（带控制台日志），首次运行会自动
创建 `.venv` 并安装依赖。

### 界面语言

- 在【设置与诊断 → 界面语言 / Language】中切换，立即生效并记住选择。
- 启动时指定：`NetScope.exe --lang en-US`（或 `--lang zh-CN`），也可设置环境变量 `NETSCOPE_LANG`。
- 默认：跟随 Windows 系统界面语言（中文 → `zh-CN`，其它 → `en-US`）。

### 测试与自检

```bat
.venv\Scripts\python -m pytest tests\ -q
.venv\Scripts\python main.py --self-check
.venv\Scripts\python main.py --lang en-US --self-check
```

### 重新打包便携版

本机已安装 Nmap（或在 `bundled_nmap\` 放一份便携 Nmap）；如需随包 Nuclei/fscan，可先运行
`tools/setup_nuclei.py`、`tools/setup_fscan.py`、`tools/setup_nuclei_templates.py`（会自动下载并
校验官方 SHA-256 到 `vendor_tools\`），然后：

```bat
.venv\Scripts\python tools\build_package.py
```

产物为 `dist\NetScope\` 与便携 ZIP。**打包产物中不包含 Npcap 安装器**（遵循其许可证）。

## 合法使用声明

本工具仅用于网络管理与**获得授权的**安全测试。对任何网络或主机进行扫描前，你必须先取得授权。
作者不对因使用或滥用本软件及第三方工具造成的任何直接或间接损失负责。

## 许可协议

NetScope 原创源代码采用 **GPL-2.0** 许可（见 [`LICENSE`](LICENSE) 与
[`LICENSE-GPL-2.0.txt`](LICENSE-GPL-2.0.txt)）。第三方组件遵循各自许可协议，见
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

---

[English version →](README.md)
