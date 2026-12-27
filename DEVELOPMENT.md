# NetScope 开发文档（DEVELOPMENT.md）

> **版本**：对应 NetScope v1.3.1 ｜ **适用平台**：Windows 10/11 x64（Python 3.13 + PySide6）
>
> ## ⚠️ 文档与代码维护铁律（最高优先级，任何修改不得绕过）
>
> 1. **AI 全权维护**：本程序的代码与开发文档完全由 AI（Hex）独立编写和维护，用户不手动修改代码。重构时无需保留兼容“手工改码”的妥协分支，但必须同步改全所有调用方、测试脚本与文档。
> 2. **每次修改必更新文档**：任何功能、UI、参数、安全策略、依赖或打包脚本变更，**在打包与交付之前**必须同步更新本文档受影响章节，并在文末【变更日志】追加一条记录（日期、版本、涉及文件、行为变化、验证证据）。禁止只改代码不改文档。
> 3. **代码注释必写**：
>    - 每个 `.py` 模块顶部有模块 docstring，说明职责、输入输出与关键约束；
>    - 公开类与公开函数必须有 docstring（职责、参数、返回值、副作用）；
>    - 非直觉实现（权限差异、协议字节布局、管道/超时处理、安全锁参数、指纹优先级等）必须写行内注释解释**为什么这么做**，而不仅是复述代码。
> 4. **UI 改动必须遵守第 7 章视觉层级规范**，禁止再次引入多个高亮主按钮、重复状态区、盒子套盒子等造成“混乱、没重点”的结构。
> 5. **临时文件清理**：测试/诊断临时文件与废弃构建产物一律通过 `python C:\Users\User\.workbuddy\scripts\trash.py <path...>` 移入回收站，不永久删除（用户明确要求）。
> 6. **UI 性能与数据有界红线**（详见 6.1 节，违者阻断交付）：
>    - **禁止在 UI 主线程或循环热路径调用 `socket.getservbyport()` 等同步系统级端口/名称解析 API**；端口服务名查询必须走 `SERVICE_DB.service_name()`（纯内存 O(1)）。
>    - **禁止把大规模扫描的未开放端口（closed）无界写入 `port_states` 或任何持久化字典**；`port_states` 中每台设备的非 open 状态条目上限为 `MAX_CLOSED_PORT_STATES = 256`。
>    - **禁止跨页直接无防抖连接重载表格的槽函数**；页面刷新必须复用单次 `get_host_full()` 快照，禁止一次刷新内重复深拷贝同一记录或为一项网关字符串调用 `analysis_summary()`。
>    - 新增性能护栏测试位于 `tests/test_perf_guard.py` 与 `tests/test_ui_isolation.py`，每次修改相关逻辑必须通过。
>    - **UI 主线程零 I/O 隔离红线（详见 6.2 节）**：禁止在 UI 槽函数/页面构造中直接调用 `run_capture`、`subprocess.*`、`get_npcap_info`、`SystemInventory` 未缓存子进程路径或 `intel.flush()/ingest_*`；入库与落盘统一经 `AppContext.submit_intel_task / submit_findings_and_hosts / flush_intel_async`，环境状态统一经 `get_nmap_version_text / get_npcap_info_cached` 读缓存，控制台输出经 `ConsoleWidget` 60ms 聚合缓冲。违反将直接导致 Windows 窗口 5 秒无响应判定（假死）；`tests/test_ui_isolation.py` 已对关键入口做耗时与静态引用守护。
> 7. **Git 版本控制铁律（v1.3.0 起）**：
>    - 工作区根目录为 git 仓库（分支 `main`）。**每一次代码/文档/配置修改完成后都必须立即 `git add` 并 `git commit`**，保持提交粒度清晰（一个独立修改对应一次提交），禁止堆积多轮修改不提交。
>    - 严格遵守 `.gitignore`：不提交 `.venv/`、`dist/`、`build/`、`vendor_tools/`、`vendor_drivers/`、`backups/`、`diag_dumps/`、`screenshots/`、`*.log`、`.workbuddy/`、`.i18n_*` 等本地产物与可能含内网敏感信息的文件；提交前用 `git status` 检查。
> 8. **多语言与线程生命周期铁律（v1.3.0 起）**：
>    - 新增/修改界面文案时，必须同步在 `netscope/i18n_en_*.py` 补充英文译文（`zh-CN` 原文为 key），交付前运行 `tools/i18n_coverage.py`、`tools/ui_visual_review_i18n.py --lang en-US` 与 `tests/test_i18n.py` 验证；词典模块**严禁对 `TRANSLATIONS`/`TEMPLATES`/`SEGMENTS` 二次整体赋值覆盖**（追加用 `.update({...})`），严禁把非空中文译成空串，英文译文**禁止包含 `" & "`**（Qt 助记符 `&` 会被隐藏并留下下划线）。
>    - 代码读取下拉框/列表文本做**业务判断**时，必须用 `i18n_qt.original_text(combo)` / `original_list_item_text(item)` 读取中文原文（界面文本已被翻译），不得直接依赖 `currentText()` 等于中文；优先用 `itemData()` 存业务枚举值。
>    - **QThread worker 绝不以页面为 `parent`**（统一由 `AppContext._active_threads` 持有，在 `QThread.finished` 后再 `deleteLater`）；页面销毁前必须调用 `BasePage.shutdown_for_destroy()` 停定时器、取消并断开业务信号、限时等待，防止运行时切换语言或关闭页面触发 `QThread destroyed while running` 原生崩溃。

---

## 目录

1. [项目定位与功能全景](#1-项目定位与功能全景)
2. [目录与模块职责](#2-目录与模块职责)
3. [总体架构与数据流](#3-总体架构与数据流)
4. [核心数据模型与合并规则](#4-核心数据模型与合并规则)
5. [扫描引擎与外部工具集成（含安全边界）](#5-扫描引擎与外部工具集成含安全边界)
6. [情报聚合引擎（IntelEngine）与持久化](#6-情报聚合引擎intelengine与持久化)
7. [UI 视觉层级与设计规范（硬约束）](#7-ui-视觉层级与设计规范硬约束)
8. [运行、测试、自检与打包](#8-运行测试自检与打包)
9. [已知平台坑与排错手册](#9-已知平台坑与排错手册)
10. [多语言（zh-CN / en-US）与 Git 维护规范](#10-多语言zh-cn--en-us与-git-维护规范)
11. [变更日志（Changelog）](#11-变更日志changelog)

---

## 1. 项目定位与功能全景

NetScope 是面向 Windows 的原生深色桌面网络分析工作台（PySide6 / Qt6），不依赖浏览器。核心工作流是 **“发现资产 → 深度画像 → 多引擎漏洞扫描 → 跨工具情报汇总与变化追踪”**，所有结果由同一个持久化情报池（`IntelEngine`）汇聚。

| 分组 | 页面（key） | 核心职责 | 主操作（页面唯一 primary） |
|---|---|---|---|
| 态势与情报 | 总览仪表盘 (`dashboard`) | 网络态势焦点指标、三步行动引导、实时吞吐主图、风险与进程关注 | `① 扫描内网主机`（跳内网发现页） |
| 态势与情报 | 情报汇总中心 (`intel`) | 自动吸收各页结果/本机上下文/历史报告，生成洞察、快照对比、时间线与综合报告 | `立即汇总收集` |
| 态势与情报 | 内网主机发现 (`hosts`) | 多源主机发现（ARP/ICMP/TCP Ping/NetBIOS/SSDP/mDNS/DNS），MAC 厂商与 OS 推断及证据 | `开始扫描内网` |
| 态势与情报 | 设备分析台 (`device`) | 单设备 360° 画像、服务指纹、风险台账、快照差异、NSE 追溯、备注标签、一键深度分析 | `一键深度分析` |
| 连接与端口 | 连接与接口 (`connections`) | 网卡地址/网关/DNS/速率、TCP/UDP 连接与进程归属、筛选导出与远端联动测试 | 无 primary（自动刷新页，手动刷新用普通次级按钮） |
| 连接与端口 | 端口扫描器 (`ports`) | 高并发 TCP Connect 扫描、二次复核、Banner、一键 Nmap `-sV` 复核 | `开始扫描端口` |
| 扫描与漏洞 | 多工具漏洞扫描 (`vuln`) | 6 引擎一体卡（Nmap NSE / 原生基线 / Nuclei / fscan / OpenVAS / vulners）并行与去重合并 | `开始漏洞扫描` |
| 扫描与漏洞 | Nmap 工作台 (`nmap`) | Nmap 参数可视化编排、9 套预设、NSE 脚本库检索、实时彩色终端、结构化 XML 结果 | `开始 Nmap 扫描` |
| 系统工具 | 命令行工具箱 (`cli`) | Ping / Tracert / Pathping / Nslookup / Curl / Test-NetConnection / Ipconfig / ARP / Netstat 等 | `运行命令` |
| 系统工具 | 设置与诊断 (`settings`) | Nmap 路径、Npcap 驱动安装、OUI 更新、权限提升、默认参数与许可证 | 无 primary（表单配置页全部用次级按钮） |

侧栏分组（`main_window.NAV_GROUPS`）：`态势与情报` → `连接与端口` → `扫描与漏洞` → `系统工具`；`QStackedWidget` 内部索引顺序由 `NAV_ITEMS` 决定，`navigate(key)` 按 key 查找索引，两套顺序互不影响。

---

## 2. 目录与模块职责

```text
<workspace>/
├── main.py                       # 程序入口：QApplication 初始化、深色样式、--self-check 自检入口
├── DEVELOPMENT.md                # 本开发文档（每次修改必更新）
├── 使用说明.txt                   # 面向最终用户的中文使用说明（随便携包分发）
├── requirements.txt              # Python 依赖清单
├── run_netscope.bat              # 源码无控制台启动
├── run_console.bat               # 源码带控制台日志启动
├── build_exe.bat                 # 一键调用 tools/build_package.py 打包
├── .gitignore                    # Git 忽略规则（忽略虚拟环境/打包产物/第三方大文件/本地诊断数据）
├── netscope/
│   ├── __init__.py               # APP_NAME / APP_TITLE / __version__
│   ├── i18n.py                   # 多语言核心（语言优先级、set_language 通知、tr() 三层回退 + 多行翻译）
│   ├── i18n_en.py / i18n_en_*.py # en-US 英文词典（core / pages / backend / templates / extra 合并加载）
│   ├── config.py                 # %APPDATA%\NetScope 目录、settings.json 读写（原子替换）、默认值（含 language）
│   ├── models.py                 # HostInfo / PortInfo / ConnectionInfo / InterfaceInfo / Finding / NmapReport 等纯数据模型
│   ├── utils.py                  # 目标/端口解析、编码解码（UTF-8→OEM→MBCS）、run_capture、Nmap/Npcap 路径与权限检测
│   ├── oui.py                    # OUI 厂商库（离线 Nmap 前缀库 + 可选 IEEE 在线合并 + 本地随机 MAC 识别）
│   ├── inventory.py              # 本机网卡/连接/网关/DNS/速率采集（psutil + ipconfig /all）
│   ├── probes.py                 # Ping（采 TTL）、TCP Ping、NetBIOS NBSTAT 编解码、mDNS、SSDP、ARP 缓存解析
│   ├── ports.py                  # 常见端口服务库 SERVICE_DB、TCP Connect 扫描（滑窗+二次复核+Banner）
│   ├── osdetect.py               # 基于 TTL/开放端口/NetBIOS/UPnP/mDNS 的多源 OS 启发式推断与证据链
│   ├── discovery.py              # 内网主机发现主流程 discover_network（分阶段并发、流式回调、Nmap 结果合并）
│   ├── nmap_runner.py            # Nmap 预设、参数构建、风险分级（exploit/dos/brute/external 提示）、NSE script.db 解析
│   ├── nmap_parse.py             # Nmap XML → NmapReport / HostInfo / PortInfo（含 \xHH 转义还原）
│   ├── http_probe.py             # 原始 Socket 直连 HTTP/TLS 探测器（绕过系统代理）与纯 Python ASN.1 证书解析
│   ├── vuln_native.py            # 自研原生安全基线审计引擎（未授权只读验证、FTP 匿名、TLS、HTTP 头与 TRACE）
│   ├── openvas_client.py         # OpenVAS / GVM 连接器（python-gvm GMP 在线联动 + OpenVAS XML 报告解析）
│   ├── vuln_scan.py              # 多引擎漏洞编排器 + fscan 安全封装 + Nuclei JSONL 编排 + 跨工具 Finding 合并 + MITRE CVE 查询
│   ├── intel.py                  # IntelEngine：跨页面持久化资产/风险/快照/时间线/来源情报池与中文洞察生成
│   ├── intel_reports.py          # 设备报告与全局情报综合分析 HTML/JSON/CSV 导出（内联 CSS/JS 深色交互报告）
│   ├── reports.py                # 主机资产与 Nmap 报告导出（HTML/CSV/JSON/TXT/XML）
│   ├── cli_catalog.py            # 命令行工具参数 Schema 与风险分级（safe / active / risky）
│   ├── workers.py                # FunctionWorker / StreamProcessWorker（QThread 包装，支持取消与进程树终止）
│   ├── selfcheck.py              # --self-check 自检：后端环境 + 10 个 UI 页面构造 + 错误捕获，输出 JSON
│   └── ui/
│       ├── theme.py              # 调色板令牌、NetScopeProxyStyle（自绘复选/单选勾）、DARK_QSS、深色标题栏
│       ├── icons.py              # 纯 QPainter 矢量图标、应用 Logo 绘制与 .ico 生成
│       ├── widgets.py            # Card / StatCard / DataTable / NumericItem / ConsoleWidget / TrafficChart / CollapsibleSection / EngineCard
│       ├── base_page.py          # BasePage：页面后台任务与进程 worker 生命周期托管、安全取消、导出辅助
│       ├── state.py              # AppContext：全局共享状态、跨页跳转信号、统一情报池入口与节流信号合并
│       ├── finding_widgets.py    # FindingBrowserWidget：风险浏览/筛选/状态流转/证据链/MITRE 查询/报告导出复用控件
│       ├── nse_dialog.py         # NSE 脚本库检索与勾选对话框（含风险类别标色）
│       ├── main_window.py        # MainWindow：分组侧边栏、顶栏、页面栈、跨页信号派发、启动自动收集
│       └── pages/                # 10 个业务页面（与第 1 章表格 key 一一对应）
├── vendor_drivers/               # npcap-1.83.exe（已验证官方 Authenticode 签名）
├── vendor_tools/                 # nuclei（exe + 官方模板 zip + LICENSE）与 fscan（exe + LICENSE + help）
├── tools/
│   ├── build_package.py          # PyInstaller onedir 打包 + 捆绑 Nmap/Nuclei/fscan/Npcap + 纯净环境实测 + ZIP
│   ├── setup_nuclei.py / setup_nuclei_templates.py / setup_fscan.py  # 官方发布下载、SHA256 校验与模板打包脚本
│   ├── ui_e2e_test.py            # 原 7 页真实网络端到端测试与截图
│   ├── ui_e2e_v2_test.py         # 新增三页真实并发/导入/深度分析端到端测试与截图
│   └── ui_visual_review.py       # v1.2.0 全 10 页真实字体截图渲染 + 单主按钮自动审查脚本
└── tests/                        # pytest 单元测试：test_core.py / test_vuln_intel.py / test_ui_rules.py（UI 规范守护）
```

---

## 3. 总体架构与数据流

```text
┌──────────────────────────── MainWindow（分组侧栏 + 顶栏 + QStackedWidget） ───────────────────────────┐
│  10 个 BasePage 子页面  ──信号──▶  AppContext（ctx）                                               │
│  · 每次扫描用 run_task / run_process（后台 QThread，禁止阻塞 UI 线程）                               │
│  · 页面内边跑边通过 ctx.merge_host / ctx.merge_hosts_bulk / ctx.ingest_findings_and_hosts 入池        │
└───────────────────────────────────────┬────────────────────────────────────────────────────────────┘
                                        │ 统一入口（同时更新 ctx.hosts 视图缓存与 intel 持久情报池）
                                        ▼
┌────────────────────────── IntelEngine（netscope/intel.py） ─────────────────────────────────────────┐
│  · intel_assets.json：按 IP 聚合的设备记录（MAC 历史、主机名别名、端口状态时间戳、来源、标签备注、快照） │
│  · intel_findings.json：按 uid 去重的漏洞台账（各工具证据、状态 open/ignored/resolved、首末次发现时间） │
│  · 元数据：已处理报告文件 mtime 索引（增量导入）、全局事件时间线                                        │
│  · 落盘策略：内存立即生效 + 节流写盘（_dirty 标记，flush 原子写临时文件再 replace）                    │
└───────────────┬─────────────────────────────────────────┬──────────────────────────────────────────┘
                │ 读取情报资产/端口生成扫描范围               │ intel_changed 信号（QTimer 节流合并）
                ▼                                         ▼
┌──────────────────────── 扫描引擎层（纯 Python，可脱离 Qt 独立测试） ───────────────────────────────────┐
│ 内网发现 discover_network │ 端口扫描 scan_tcp_ports │ Nmap（子进程 -oX XML）                          │
│ 多工具漏洞编排 run_multi_vuln_scan：ThreadPoolExecutor 并行调度：                                    │
│   ├─ Nmap 安全 NSE（分批 12 台，批完立即解析 XML，限时杀进程树）                                     │
│   ├─ 原生基线 vuln_native（Socket 直连绕过代理，只读验证）                                           │
│   ├─ Nuclei（JSONL 输出，-duc -ni，模板自动解压/下载）                                              │
│   ├─ fscan（安全参数白名单 + 强制 -nobr -noredis，隔离临时目录 JSON 输出）                           │
│   ├─ OpenVAS（GMP TLS 连接 gvmd 或 XML 导入）                                                      │
│   └─ vulners（默认关闭，显式确认后才把版本发外网）                                                  │
└────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

**关键边界原则**：
- **视图缓存与持久情报分离**：`ctx.hosts` 和主机发现页的 `view_hosts` 服务于当前表格展示，允许“清空列表”；`ctx.intel` 是长期情报池，只能在【情报汇总中心 → 数据维护】里经二次确认清空。
- **后端不 import Qt**：`discovery.py`、`ports.py`、`vuln_scan.py`、`intel.py` 等核心后端不依赖 Qt，进度通过回调函数上报，方便用 `pytest` 直接做真实网络测试，也方便未来换 UI 或加 CLI 模式。
- **跨页跳转统一走 `AppContext` 信号**：`navigate_requested`、`nmap_requested`、`cli_requested`、`portscan_requested`、`device_requested`、`vuln_requested`，页面之间不直接互相 import 实例。

---

## 4. 核心数据模型与合并规则

### 4.1 `PortInfo` 与指纹来源优先级
- 键：`f"{protocol}/{port}"`（`protocol` 严格为传输层 `tcp` / `udp`，**不要把 fscan 的 `details.protocol` 应用协议名写进 `PortInfo.protocol`**——fscan 的 `protocol` 字段存的是 `"http"`，踩过导致 80 端口拆成两行的坑）。
- `merge()` 优先级：
  - `state`：按 `open(4) > open|filtered(3) > filtered(2) > closed(1)` 升级；
  - 服务产品/版本等指纹：按来源权重 **`nmap-sv`(4) > nmap(3) > native(2) > fscan(1) > 未知(0)`** 比较，高权重来源可覆盖低权重，低权重只能补充空字段（解决 fscan 把网关 80 猜成 `Open Lighting Architecture daemon` 覆盖真实指纹的问题）；
  - `scripts`（NSE 输出字典）按键合并，`cpe` 去重并集，`banner` 取较长非空值。

### 4.2 `HostInfo` 合并规则
- OS 名称/家族：**Nmap `-O` 精确结果（`os_accuracy > 0`）不被启发式覆盖**；多来源主机名放入 `aliases` 列表去重保存，主 `hostname` 取首个非空。
- 本机自身 IP 自动补本机网卡 MAC（ARP 表通常不列本机自己的 MAC）。
- 随机化/本地管理 MAC 判断：首字节 `& 0x02 != 0`（IEEE UAA/LAA 位标准），不要用固定前缀列表漏判。

### 4.3 `Finding`（漏洞风险）与跨工具合并
- 严重度枚举：`critical` / `high` / `medium` / `low` / `info`，中文映射 `SEVERITY_CN`。
- `uid`（规范合并键 `canonical_uid`）：
  - 含 CVE 编号时优先按 `(ip, port, protocol, cve)` 合并，让不同工具报同一 CVE 收敛为一条；
  - 无 CVE 的明确类型（如 Redis 未授权、FTP 匿名、TLS 旧协议）按类型指纹 `(ip, port, canonical_type)` 合并；
  - 其余回退 `(tool, plugin_id, ip, port, title)`。
- 合并后行为：
  - `tools` 列表记录所有报出该风险的工具名，`tool_evidence[tool]` 分别保留各工具原始证据；
  - `cross_validated = True` 当且仅当 `len(tools) >= 2`（多工具交叉确认）；
  - `confidence` 取多来源证据加权提升（有实测 Banner/握手证据 + 工具确认最高）；
  - `severity` 取各来源最高严重度（`SEVERITY_ORDER`），`cvss` 取最高分值；
  - `status` 生命周期：`open`（待处理）/ `ignored`（已知忽略，重扫命中保持忽略）/ `resolved`（标记已修复；重扫再次命中视为**复现**，自动改回 `open` 并写入时间线）。

---

## 5. 扫描引擎与外部工具集成（含安全边界）

### 5.1 Nmap 与 Nmap 安全 NSE
- 随包内置 `nmap/` 完整目录，`find_nmap()` 查找顺序（v1.2.1 起 **本地优先，避免 `shutil.which` 扫 PATH 40ms/次**）：用户设置路径（文件或目录）→ 应用同目录 `nmap/nmap.exe`（便携优先）→ `Program Files(x86)/Program Files` 下的 `Nmap\nmap.exe` → 最后才回退系统 `PATH`。
- 所有外部命令使用**参数列表数组** `subprocess.Popen(args)` 执行，绝不经过 shell 字符串拼接；Nmap 目标支持多行粘贴但会拆分为独立参数。
- 普通 Nmap 工作台支持 9 套预设与 NSE 脚本库（读取 `script.db`），风险脚本类别 `exploit/dos/intrusive/fuzzer/brute` 与外网脚本会弹出强确认。
- **多工具漏洞页 Nmap NSE 编排**：
  - 脚本筛选条件：含 `vuln` 类别，且不含 `dos/exploit/intrusive/fuzzer/brute/external` 类别（`external` 必须排除，`vulners` 同时带 `safe`+`vuln`+`external` 标签，不排除会静默外发内网服务版本！）。
  - 额外硬排除 `ALWAYS_EXCLUDE_NSE`：`http-slowloris-check`（故意挂慢连接）与 `tls-ticketbleed` 等高握手量慢脚本（即使 `--script-timeout` 也难以及时打断 Lua 内循环）。默认精选集约 30 个脚本，“全部离线安全集”才包含其余慢脚本。
  - **分批 12 台主机**执行，单批 `--host-timeout` + 外层总超时 120s 兜底杀进程树；每批结束立即解析 `-oX` XML 并回调入库，杜绝跑 5 分钟颗粒无收。
  - 原始 XML 归档到 `%APPDATA%\NetScope\history\nse_vuln_*.xml`。

### 5.2 自研原生基线引擎（`vuln_native.py`）
- **必须绕过系统代理**：用户机器 WinINET 开着 `127.0.0.1:10864` 代理（xray），Python 默认 `urllib` 会读代理设置把内网 HTTP 请求发给本地代理，造成假开放/假响应。因此 `http_probe.py` 使用**原始 `socket.create_connection` 直连**，TLS 使用 `ssl.SSLContext.wrap_socket` 裸握手。
- **只读无破坏验证**：
  - Redis：只发 `PING\r\n`，回复 `+PONG` 判定未授权；绝不发送 `SET/CONFIG/SAVE/SLAVEOF`。
  - Docker API：只读 `GET /version`；Elasticsearch：只读 `GET /`；Memcached：`stats` 只读统计；ZooKeeper：`ruok` 四字命令。
  - FTP 匿名：`USER anonymous` + `PASS anonymous@` 返回 230 即确认，立即发送 `QUIT`，不执行 `LIST/RETR`。
  - HTTP TRACE：带随机 nonce 的 `TRACE` 请求，响应体同时包含标记与 `TRACE` 方法回显才确认，避免“看到 Allow 头含 TRACE 就误报”。
  - 证书解析：纯 Python DER ASN.1 解析器读取有效期/自签/主题，无第三方 SSL 库强依赖。

### 5.3 Nuclei（随包 3.11.1 + 模板 v10.5.4）
- 查找顺序：应用同目录 `tools/nuclei/nuclei.exe` → 设置指定路径 → PATH。
- 默认安全参数：`-jsonl`、`-duc`（禁止自动更新检查联网）、`-ni`（禁止 Interactsh 外带回调）、`-etags dos,fuzz,intrusive`（标签黑名单）、`-rl` 限速（默认 100/s）、`-timeout` 与 `-mhe` 错误阈值控制。
- 默认 `-as` 按 Wappalyzer 技术栈匹配模板，避免对纯非 Web 端口盲跑上万 Web 模板；用户可选高危 CVE、暴露面或自定义标签。
- **模板库自动准备（`ensure_nuclei_templates`）**：优先使用已解压目录 → 查找随包 `tools/nuclei/nuclei-templates-v10.5.4.zip` 自动离线解压到 `%APPDATA%\NetScope\nuclei-templates\`（只解一次） → 都没有才联网下载官方模板。扫描时显式 `-t` 指定该目录，规避 Nuclei v3.11 自定义 `-ud` 参数不写盘的行为变化。

### 5.4 fscan（随包 2.2.4）安全封装
- **参数风格特殊性**：fscan 的 `-h` 是“目标 IP”，不是 help！查看帮助要用 `-help`。
- **强制安全参数（用户无法通过附加参数覆盖）**：`-nobr`（禁弱口令爆破）、`-noredis`（禁 Redis 利用写键）、`-nocolor`、`-nopg`、`-f json`、`-o <隔离临时目录>/result.json`。不使用 `-no`（它会连 JSON 文件也不输出）。
- **附加参数硬拦截黑名单**：含 `-rf`（写 SSH 公钥）、`-rsh`、`-local`、`-user`、`-pwd`、`-pass`、`-brute`、`-persist`、键盘记录、反弹 Shell 等写入/凭据/持久化参数一律抛 `ValueError` 拒绝执行。
- 工作目录设为每次扫描独立的临时目录，结束后读取 `-o` JSON（顶层键：`summary`、`ports`、`services`、`vulns`、`hosts`），`TypeVuln` 的详情在 `details` 字典（`poc` / `vul` / `msg` 等键）。

### 5.5 OpenVAS / Greenbone GVM
- OpenVAS 不是 Windows 单文件工具，集成方式为：
  1. **在线 GMP 远程扫描**（`python-gvm`）：
     - 使用 `from gvm.protocols.gmp import GMP` 上下文管理器自动协商版本；
     - 密码传给 `gmp.authenticate(username, password)`；**切勿把密码传给 `TLSConnection(password=...)`**（那个参数是 TLS-PSK 预共享密钥）；
     - `start_task` 返回 HTTP 202（Accepted）属正常，成功判定必须接受 `200 <= status < 300`；
     - 异常字符串中若包含密码一律替换为 `***`；密码绝不写入 `settings.json` 或日志（防御性写 `openvas_password = ""`）。
  2. **XML 报告导入**：解析 `<report><results><result>`（兼容 `<get_report_response>` 包裹），读取 NVT OID/名称、`cve` ref、CVSS、threat、端口与 solution；过滤 `threat=False Positive` 或 Log 类低价值噪音（按选项保留 info）。导入后可安全去重合并进风险台账。

---

## 6. 情报聚合引擎（IntelEngine）与持久化

- **数据文件**：
  - 配置与目录：`%APPDATA%\NetScope\`（`settings.json`、`history\` 报告归档、`cache\` CVE 缓存、`nuclei-templates\` 解压模板）
  - 情报文件：`intel_assets.json`（资产、快照、时间线、已导入文件 mtime）、`intel_findings.json`（风险台账）。
- **自动收集时机**：
  - 程序启动约 1.2s 后后台线程静默执行 `ingest_local_context`（网卡/监听/ARP 邻居，ARP 邻居标记为 `passive` 被动线索而非 `up` 主动在线）+ `ingest_existing_reports`（扫描 `HISTORY_DIR` 中未导入或 mtime 变化的 Nmap XML / OpenVAS XML / fscan JSON）；
  - 各页面扫描过程中通过 `AppContext.merge_host` / `merge_hosts_bulk` / `ingest_findings_and_hosts` 实时入库；
  - `MainWindow._flush_timer` 每 25s 将脏数据落盘，`AppContext.shutdown_all()` 退出前强制 `flush()`。
- **快照与差异对比**：
  - `record_snapshot(ip)` 记录当前开放端口集合、OS 名称、风险 UID 集合与计数；主机深度分析或用户手动触发基准快照时生成。
  - `compare_ip_snapshots(ip)` 对比最近两份快照，输出“新开端口、关闭端口、OS 变化、风险新增/减少”；端口状态更新只针对**本轮实测过的端口**（`tested_ports_map`），避免把没测的端口误判为“已关闭”。
- **在线 CVE 查询（`query_mitre_cve`）**：请求 `https://cveawg.mitre.org/api/cve/<CVE>`，结果缓存到 `cache/<CVE>.json`；CVSS 需要同时查 `containers.cna.metrics` 和 `containers.adp[].metrics`（部分 CVE 的 CNA 没有 metrics，分数在 CISA ADP 容器里）；同时提取 ADP 中的 **CISA KEV / SSVC 在野利用情报**。

### 6.1 `port_states` 有界存储、自动迁移与 UI 查询性能红线（v1.2.1 新增）

- **`port_states` 语义与有界规则**：
  - 只记录“当前开放端口”与“历史上曾记录过、本轮测后关闭的少量端口”的最新状态及时间戳；
  - `ingest_hosts` 处理 `tested_ports_map` 时，**只为 `port_states` 中已存在的 key 更新 `closed`**（时间复杂度 O(当前记录数)，而非 O(65535)），绝不给从未开放过的端口新建 closed 条目；
  - `_prune_port_states(rec)` 对每台设备非 open 记录按 `ts` 保留最多 `MAX_CLOSED_PORT_STATES = 256` 条，`open` 记录永不裁剪；
  - 快照差异计算依然基于本轮 `tested_ports_map` 与 `before_open` / `after_open` 集合差集，不依赖 closed 记录是否落盘，因此裁剪不影响“端口不再开放”的检测准确度。
- **旧版数据自动迁移**：
  - `IntelEngine._load()` 在读取 `intel_assets.json` 后立即对每个 `rec` 执行 `_prune_port_states`；若发生裁剪则置 `_dirty_assets = True`，在下次 `flush()` 时将瘦身后的紧凑 JSON（`separators=(",", ":")`，无 indent）原子写回磁盘。
- **服务名查询零系统调用（`ports.py`）**：
  - `ServiceDatabase._load()` 一次性把随包/系统 `nmap-services`、Windows `System32\drivers\etc\services`（去 `#` 注释）与 `FALLBACK_SERVICES` 合并进 `self._map`；未显式传入 `nmap_path` 时通过 `find_nmap("")` 定位随包 Nmap 目录的 `nmap-services`；
  - `service_name(port, protocol)` 仅做 `self._map.get(...)` 并立即返回，**已彻底移除 `socket.getservbyport()`**。
- **UI 刷新与信号约束**：
  - `DeviceAnalysisPage.load_device()`：每次只调用一次 `get_host_full(ip)` 并把返回的 `full` 传给 `_load_ports_tab(full)` / `_load_diff_tab(full)` / `_load_raw_tab(full)`；取网关用轻量接口 `intel.get_network_context()`；`_load_ports_tab` 使用 `full["port_states"]`（深拷贝），严禁无锁访问 `ctx.intel.records`，并且**先按 `only_open` 和搜索词过滤再拼行**，不再预先实例化数万个 `PortInfo`；用户正在编辑名称/备注框时（`hasFocus()`）后台刷新不覆盖输入框；深度分析 `done()` 去掉重复 `flush()` 并补 `on_error` 恢复主按钮。
  - `AppContext.ingest_findings_and_hosts()` 统一调用 `schedule_intel_signal()`（450ms 防抖合并），不再直接 `intel_changed.emit()`。
  - `IntelSummaryPage` 对 `intel_changed` 使用 400ms 单发 `QTimer` 防抖，页面不可见时只置 `_pending_refresh` 脏标记、不重建表格，切回（`on_show`）时补刷。
- **排障工具**：`tools/hang_watchdog.py`（管理员权限运行：`sudo --inline .venv\Scripts\python.exe tools\hang_watchdog.py --pid <PID>`）通过 `SendMessageTimeoutW(WM_NULL)` 每 0.3s 探测主窗口消息响应，无响应持续超阈值时自动调用 `py-spy dump --native` 抓取所有线程 Python+C 栈与子进程/TCP/线程 CPU 快照到 `diag_dumps/`，是定位 Windows GUI 间歇性假死的首选手段。

### 6.2 主线程零 I/O 隔离架构（v1.2.1 新增，回答“有没有把 UI 线程单独剥离”）

> **结论先行**：Qt 硬性规定所有 `QWidget` 的创建、绘制、布局与事件循环必须在唯一的 GUI 主线程上，无法把 UI“搬”到普通后台线程（强行挪动会随机崩溃）。正确工程做法是 **“UI 线程只做微秒级内存操作与控件属性赋值，所有 I/O、子进程、耗时计算全部移出主线程”**。v1.2.1 对全部 10 个页面做了主线程阻塞点全量审计并落地以下隔离层：

1. **情报写入单线程 FIFO 后台队列（`AppContext._intel_executor`，thread `ns-intel-io`）**：
   - `submit_intel_task(fn, on_done=None)`：把 `intel.ingest_hosts / ingest_findings / set_finding_status / remove_findings / flush` 等写/落盘操作投递到 `ThreadPoolExecutor(max_workers=1)` 串行执行。单线程既保证入库/快照严格 FIFO 顺序，又避免多线程同时写同一个 `.tmp` 文件互踩（`.tmp` 文件名额外带 `threading.get_ident()` 防撞）。
   - `merge_host()`：主线程只在 `_hosts_lock` 保护下合并会话内存字典并返回深拷贝，`intel.ingest_hosts` 放到后台队列（`_merge_into_session` 纯内存，微秒级）。
   - `merge_hosts_bulk()`：批量主机合并入后台队列（含全端口 `tested_ports_map`），主线程只做内存合并与 `hosts_bulk_changed.emit()`。
   - `submit_findings_and_hosts(findings, hosts, label, on_done)`：漏洞发现 + 富化主机异步入库，后台完成 `ingest_hosts → ingest_findings → flush` 后通过 `_intel_done_signal.emit(on_done, st)`（AutoConnection 自动排队回主线程）执行 `on_done(st)` 更新 UI。同步兼容入口 `ingest_findings_and_hosts()` 保留给测试/脚本。
   - `flush_intel_async()`：`MainWindow._flush_timer`（25s）改调异步 flush，主线程不再周期性被 JSON 序列化与写盘卡顿。
   - `wait_intel_idle(timeout)`：测试或退出流程在主线程有界等待队列排空；`shutdown_all()` 先取消 worker → 等队列排空（≤3s）→ 最终 `flush()` → 关闭两个线程池。
   - 后台任务异常写入 `errors.log`（`[intel-bg]` 前缀）并继续处理后续队列，不静默丢失。
2. **后台环境探测缓存（`AppContext._sys_probe_executor`，thread `ns-sys-probe`，2 线程）**：
   - `get_nmap_version_text(nmap_path, force=False)`：首次未缓存时后台执行 `nmap --version`，完成后 `env_probe_changed.emit()`；主线程只读缓存，未就绪时顶栏显示“Nmap 检测中…”。
   - `get_npcap_info_cached(ttl=15, force=False)`：后台刷新 Npcap 状态（含注册表读取与 `sc.exe query npcap`），主线程只读缓存。
   - `MainWindow.refresh_status_badges()` 与 `SettingsPage.refresh_environment()` 均改为读上述缓存，**不再直接调用 `run_capture` / `get_npcap_info`**；设置页“重新检测环境”按钮调 `_force_refresh_environment()` 强制后台重查，`env_probe_changed` 信号到达后自动刷新界面（不产生循环：非 force 读取命中缓存直接返回）。
   - `IntelSummaryPage` 同时订阅 `env_probe_changed` 走 400ms 防抖刷新入口，后台探测完成后页面统计自动更新。
3. **`SystemInventory` 陈旧缓存 + 后台刷新（stale-while-revalidate）**：
   - `_routes()`（`route print -4`）与 `_ipconfig()`（`ipconfig /all`）均改为：命中 20s TTL 缓存直接返回；过期时**立即返回旧缓存**并向 `ns-inventory-refresh` 线程池提交后台刷新；首次启动尚无缓存时主线程最多等待 `_FIRST_WAIT_SEC = 0.8s`，超时返回空列表，绝不把页面构造/切页拖到数秒。
4. **控制台输出洪峰聚合（`ConsoleWidget`）**：
   - `append_line()` 仅入 `_line_buffer` 并经 60ms 单发 `QTimer` 合并 `_flush_buffer()` 一次写入；`_append_lines_now()` 使用 `cursor.beginEditBlock()/endEditBlock()` 将整批插入合并为一次 `QTextDocument` 编辑事务；
   - 单批超过 3000 行自动截断中间只留首尾（提示“已省略中间 N 行”）；搜索高亮改为 150ms 防抖且搜索框为空时 O(1) 清空，不再每次按键/每行输出全文扫描重高亮。
5. **其余主线程阻塞点修复**：
   - `DeviceAnalysisPage.start_deep_analysis` 完成回调改走 `submit_findings_and_hosts(..., on_done=_stored)`，并新增 `on_error` 恢复“一键深度分析”按钮可用；
   - `VulnScanPage._on_scan_done` 最终合并改走 `submit_findings_and_hosts`；
   - `IntelSummaryPage._reimport_selected_source` 从主线程同步导入改为 `run_task(job)` 后台 worker 执行；
   - `FindingBrowserWidget.set_status / _remove_selected` 改为 `submit_intel_task(..., on_done=self._after_intel_write)`，主线程只刷新表格。
6. **自动化护栏**：新增 `tests/test_ui_isolation.py`（5 项）：
   - `merge_host` 主线程 < 80ms、`merge_hosts_bulk` < 120ms 且后台队列最终 8 台主机全部落盘可重载；
   - `submit_findings_and_hosts` 调用 < 100ms，`on_done` 8 秒内回到 Qt 主线程且拿到 `new >= 1` 统计；
   - 静态断言 `main_window` 不再有 `run_capture`/`get_npcap_info`、`settings` 不再有 `get_npcap_info`；
   - `SystemInventory.get_interfaces()` 首次调用 < 1.6s；
   - `ConsoleWidget` 写入 5000 行 < 2s 且包含截断提示。
   - 加上 `tests/test_perf_guard.py`（4 项）与原有 26 项，全量 `pytest` 共 **35 项**（实测 14.44s 全部通过）。

### 6.3 剩余主线程耗时操作全量剥离（v1.2.1 第二轮，回应“那其他的耗时操作都剥离出来了吗？”）

> 第一轮隔离后对全部 10 个页面再次做“点击/定时器/构造/回调”全量审计与实测（`tools/bench_ui_thread_ops.py`），又揪出 7 类残留主线程重活并全部后台化：

| 残留耗时点 | 实测耗时 | 剥离方案（落地位置） |
|---|---|---|
| 10 个页面在 `MainWindow.__init__` 中同步构造（`settings` 815ms、`hosts` 450ms、`vuln` 409ms） | 合计 **1874 ms** | 见下方逐项；优化后合计 **265 ms（-86%）**，由 `test_all_pages_construct_fast` 护栏守住（<1.2s） |
| `SettingsPage.refresh_environment` 每次同步 `check_cli_availability`（15 次 `shutil.which` 扫 PATH） | 322 ms | `AppContext.get_cli_availability_cached()` 后台计算 + 缓存 + `env_probe_changed` 刷新；未就绪时表格显示“正在后台检测命令行工具可用性…” |
| `VulnScanPage._refresh_tool_pills` 每次同步 `get_nuclei_templates_status()`（`rglob` 扫 14,633 个 yaml） | 270 ms | `AppContext.get_nuclei_templates_cached()` 后台缓存；未就绪显示“官方模板统计中…”；模板更新/改路径后 `force=True` 后台重算 |
| `find_nmap()` / `find_nuclei()` / `find_fscan()` 在本地随包/安装目录命中之前先执行 `shutil.which()` 扫 PATH | `find_nmap` 40ms/次、`find_nuclei/fscan` 40ms+/次（×4 次=160ms） | `utils.find_nmap`、`vuln_scan._find_bundled_tool` 改为**本地候选全部未命中时才回退 PATH**；实测 `find_nmap` 0.96ms、`find_nuclei` 1.6ms |
| `SystemInventory.get_interfaces()` / `local_subnets()` 首次无缓存时最多等 0.8s 的同步 `route`/`ipconfig` | 0.8s/次，`hosts` 构造 450ms | 新增 `allow_wait=False` UI 非阻塞模式（只读缓存、缺失立即返回空并触发后台刷新），`add_refresh_listener` + `env_probe_changed` 在后台完成后自动补填默认网关/网段；覆盖 `hosts.py`（“正在后台识别本机网段…”占位 + “刷新”按钮 `_refresh_subnets_async` 强制后台重采）、`portscan.py`、`cli_tools.py`（网关就绪自动填入目标框）、`nmap_page.py`（未就绪弹“仍在后台识别，请稍候重试”） |
| Nmap 扫描结束在主线程读取整个 XML、写历史归档、解析；`load_selected_history` 主线程解析历史 XML | 随 XML 体积增大（可达数 MB～数十 MB） | `_on_nmap_finished` 把“读临时 XML → 删临时文件 → `save_scan_history` 归档裁剪 → `parse_nmap_xml` 解析”整条链放入 `run_task(work)` 后台 worker；`load_selected_history` 改 `run_task` 后台解析 |
| **8 处报告导出**在主线程同步生成并写盘（设备页、情报中心综合报告、情报中心单设备、风险台账、主机页、连接页、端口页、Nmap 页） | 数据量大时数百 ms～数秒 | `BasePage.run_export_async(fn, on_success, ...)` 统一辅助（后台 worker + 主线程回调 + 失败弹窗）；`FindingBrowserWidget.export_filtered` 改 `ctx.start_function_worker`；所有导出传**不可变列表/对象快照**防止后台导出期间前台数据变动 |
| `ctx.save_settings()` 每次保存设置都在主线程 `oui.reload()`（可能解析数 MB IEEE CSV） | 54ms（有 CSV 时更高） | `AppContext.save_settings` 主线程只更新内存引用 + 立即 `environment_changed.emit()`，`settings.json` 落盘与 OUI 重载提交 `ns-sys-probe` 后台线程，完成后 `env_probe_changed` 刷新；新增 `persist_settings_async()` 供漏洞页保存 OpenVAS 非敏感参数使用；设置页“重新加载本地库”改 `_reload_oui_async` |
| 设备页 `save_notes` / `record_snapshot`、情报页清空台账/重置全库在主线程同步写盘 | 随数据量 | 全部改走 `ctx.submit_intel_task(..., on_done=...)` 后台串行队列，完成后回主线程刷新 |
| 设备页 `_load_ports_tab(only_open=False)` 在异常历史数据下把 6.5 万条“状态追踪”行全部塞进 `QTableWidget` | `DataTable.set_rows(65531 行)` **9.8 s** | 历史追踪行按时间倒序最多展示最近 `MAX_TRACE_ROWS = 500` 条，计数标签明确显示“历史状态追踪共 N 条，仅展示最近 500 条”；正常瘦身后数据（≤256 条）不受影响，`test_device_page_refresh_with_legacy_bloat_is_fast` 断言 < 3s 且行数 ≤ 510 |
| `get_npcap_info()` 的 `sc.exe query npcap` 子进程 32ms 与 NSE 目录/模板目录查找 | 32ms 等 | 已并入后台探测缓存与 `find_*` 本地优先；`vuln_scan.get_nuclei_templates_status` 仅在后台缓存线程执行 |

**本轮新增护栏测试**（`tests/test_ui_isolation.py`，总 9 项；全量 `pytest` 共 **39 项**）：
- `test_inventory_ui_calls_never_wait`：`get_interfaces(allow_wait=False)` + `local_subnets(allow_wait=False)` < 500ms；
- `test_tool_path_lookup_fast`：`find_nmap / find_nuclei / find_fscan` 单次 < 15ms；
- `test_export_helper_exists_and_pages_use_async_exports`：静态断言导出与 Nmap 历史/解析走后台（`run_export_async` / `run_task`）；
- `test_all_pages_construct_fast`：10 个页面同步构造合计 < 1.2s（实测 264.6ms）；
- 另：`tests/test_perf_guard.py` 的极端 6.5 万条历史状态测试加强为“耗时 < 3s 且表格行数 ≤ 510 且带仅展示最近 N 条提示”。

**实测前后对比**（`tools/bench_ui_thread_ops.py`，同一台机器）：
- 10 页构造合计：**1874.1 ms → 264.6 ms**（`settings` 814.6→11.9ms、`vuln` 409.1→15.6ms、`hosts` 450.1→63.1ms、`cli` 81.4→47.1ms）；
- 全量测试：35 项时 14.44s → 39 项 **7.64s**；`main.py --self-check` 退出码 0、`errors: []`。

---

## 7. UI 视觉层级与设计规范（硬约束）

> 本章是 v1.2.0 针对“UI 混乱、没有重点”重构时确立的规范。**后续所有 UI 新增或修改都必须遵守。**

### 7.1 视觉层级原则：少即是多，颜色只给状态和焦点
1. **Surface 明度分层代替亮边框切割**：
   - 背景 `BG` < 侧栏/顶栏 < 卡片 `Card`（`#131e30` 纯色，不再用荧光渐变） < 输入框/表格底。
   - 卡片边框统一 `1px solid rgba(148,163,184,0.09)`（极淡灰蓝，看得见边界但不抢视线）。
   - **禁止盒子套盒子**：一个 `Card` 内部不再套带标题边框的 `QGroupBox` 再套 `InnerBox`；分组用纯文字小标题（`kind="sectionLabel"`，12px 灰蓝）或直接留白分隔。
2. **表格是结果页的主角**：
   - 表头底色 `#111d30`、文字 `#94a8c4`（12px 600，不用亮青色表头字），行分隔线极淡，选中色柔和蓝。
   - 扫描进行中结果实时流入，表格区域 stretch 权重 ≥ 1，配置区高度收敛。
3. **KPI 数字默认统一色**：
   - `StatCard` 数值默认近白 `#f1f5f9`；只有表达告警语义时（如高危风险 > 0、扫描错误）才动态改为红色/琥珀色，禁止一排卡片五颜六色。
   - 非状态信息不用 `Pill` 胶囊（避免满屏小药丸）；状态优先用“小圆点 + 文字”或克制的小胶囊。
4. **主色与语义色**：
   - 品牌主色 `ACCENT = "#3b82f6"`（沉稳蓝），主按钮用**纯色 `#2563eb`**（不用廉价蓝青渐变，文字白色）。
   - 成功 `#34d399`、警告 `#fbbf24`、危险 `#f87171` 仅用于状态语义。

### 7.2 按钮三级体系（单一 Primary 原则）
| 级别 | 属性 `kind` | 用途 | 约束 |
|---|---|---|---|
| 主按钮 | `"primary"` | 当前页面的**唯一核心动作**（开始扫描/开始分析/运行命令） | **每个可见视图/工具栏最多 1 个**；固定放在配置区底部操作栏或顶部主目标行最顺手的位置；禁止藏在深层 Tab 里 |
| 次按钮 | 默认 `""` | 常用的次要动作（停止用 `danger`、复核、配置工具） | 正常深色描边按钮 |
| 弱按钮 | `"ghost"` | 导出、复制、导入、查看说明、打开目录、数据维护等辅助操作 | 透明背景、灰蓝字 `#94a8c4`，hover 才显现背景，绝不抢视线 |

### 7.3 框架布局规范
- **侧边栏分组导航**：按【态势与情报 / 连接与端口 / 扫描与漏洞 / 系统工具】4 组展示，组标题小字灰蓝；选中项左侧 3px 蓝色竖条 + 柔和蓝底。侧栏底部不再重复放环境状态卡。
- **顶栏（HeaderBar）承担全局唯一职责**：
  - 左侧显示**唯一的页面标题与副标题**（各页面内容区不再重复放页面大标题或第二排环境胶囊）；
  - 右侧只放：环境状态（Nmap / Npcap / 权限，点击跳设置页）、授权开关、非管理员时的“管理员运行”按钮。
- **高级参数收纳**：非常用开关、速率/超时微调、附加参数框、隐私开关等，统一放进 `CollapsibleSection(title, summary, expanded=False)` 折叠面板，默认收起并在一行摘要中说明当前策略（如“Nuclei 智能匹配 · 禁外带回调 · 禁爆破”）。目标输入框、模式选择、主按钮必须始终直接可见，不能藏进折叠区或需要滚动才能点到的位置。

### 7.4 通用复合组件约定
- `CollapsibleSection`（`widgets.py`）：
  - 构造：`CollapsibleSection(title, summary="", expanded=False)`；折叠时显示 `▸ 标题` + 右对齐灰色 `summary`，展开时显示 `▾ 标题` 和 `content` 容器。
  - 方法：`set_expanded(bool)` / `is_expanded()` / `toggle()`、`set_summary(text)`（配置变动时必须同步更新摘要，使用户不展开也知道当前策略）、`add_widget(w)` / `add_layout(lay)`。
  - 已使用页面：漏洞扫描（`adv_section`）、内网主机发现（`adv_section`）、端口扫描（`adv_section`）、Nmap 工作台（`adv_section`）。
- `EngineCard`（`widgets.py`）：
  - 固定高度 `102px`，内部持有调用方传入的真实 `QCheckBox`（唯一状态源），点击卡片空白区域 `mousePressEvent` 转发 `checkbox.toggle()`；说明 label 和进度条设 `WA_TransparentForMouseEvents` 穿透点击。
  - 选中态通过动态属性 `checked="true"` + `repolish()` 触发 QSS 蓝色高亮描边，未选中为灰色细边框。
  - 进度条为 4px 无边框细线（内联样式覆盖全局 QProgressBar 边框），状态三元组为 `card.status_pill` / `card.progress_bar` / `card.msg_label`。
  - 页面兼容契约：`page.engine_card_widgets[key]` 为 `EngineCard` 本体，`page.engine_cards[key]` 仍保存 `(card, pill, bar, msg)` 四元组，供 `_on_scan_event` 解包使用；扫描期间锁定 `eng_cbs[key].setEnabled(False)`，结束或异常时统一恢复。
- **下拉菜单按钮规范**：统一用普通 `QPushButton`（或 `make_button`）配合 `btn.setMenu(QMenu)`，文字里**不要**手写 `▾`（原生 `menu-indicator` 会重叠）；QSS 已给 `::menu-indicator` 预留右侧位置。不用 `QToolButton` 做菜单以免箭头样式不一致。
- **进度长文字防挤压**：单行固定高度标签用 `fontMetrics().elidedText` 截断并把完整文字放 `toolTip`（参考漏洞页与主机页的 `_set_progress_text`），避免多行 `\n` 或长文本在运行中反复撑高外层卡片。
- **表格排序安全**：`NumericItem.__lt__` **绝对禁止调用 `super().__lt__`**（PySide6 中会重入自身导致 `std::sort` C 栈溢出崩溃），自行比较 `UserRole` 排序键；IPv6 排序键用 `ip_sort_key()` 字符串而非 128 位整数（超出 Qt int64）。
- **选中行稳定**：流式刷新表格时按业务唯一 key（IP / 连接五元组+PID / 风险 UID）恢复选中，不要用固定行号映射排序后的行。

---

## 8. 运行、测试、自检与打包

### 8.1 本地运行与自检
```bash
# 创建环境与安装依赖（首次）
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt pyinstaller pytest

# 源码启动
run_netscope.bat        # pythonw 无黑框
run_console.bat         # 带控制台日志

# 自检（后端 + 全部 10 个 UI 页面实例化，且自动在 zh-CN 与 en-US 下各构造验证一遍，不弹窗、不改用户 settings.json）
.venv/Scripts/python.exe -X utf8 main.py --self-check
.venv/Scripts/python.exe -X utf8 main.py --lang en-US --self-check   # 也可指定启动语言（--lang zh-CN / en-US）

# 全部单元测试（47 项：核心、漏洞情报、UI 规范、性能护栏、UI 线程隔离、多语言一致性）
.venv/Scripts/python.exe -X utf8 -m pytest tests/ -q

# 全页面真实字体视觉审查（原生 windows QPA + WA_DontShowOnScreen，不弹窗，输出到 screenshots/i18n_<lang>_*.png）
.venv/Scripts/python.exe -u -X utf8 tools/ui_visual_review_i18n.py --lang zh-CN
.venv/Scripts/python.exe -u -X utf8 tools/ui_visual_review_i18n.py --lang en-US

# 词典静态覆盖率检查（重复键、空译文、占位符数量一致性）
.venv/Scripts/python.exe -X utf8 tools/i18n_coverage.py
```

### 8.2 界面真实渲染与端到端验证
- 截图测试**不要用 `QT_QPA_PLATFORM=offscreen`**（离屏 QPA 不加载系统字体，中文显示方框）。改用默认 `windows` QPA + `widget.setAttribute(Qt.WA_DontShowOnScreen, True)`，既能加载真实微软雅黑字体，又不会往用户桌面弹窗。
- 测试脚本：
  - `tools/ui_e2e_test.py`：原 7 页真实内网扫描/端口/Nmap/CLI 端到端 + 截图到 `screenshots/`；
  - `tools/ui_e2e_v2_test.py`：情报自动收集、四引擎并发（抓运行中截图）、OpenVAS XML 导入（用 RFC5737 文档段 `192.0.2.50` 测完自动清理）、设备深度分析、跨页跳转、报告导出；
  - 测试中的临时 XML/目录用完用 `trash.py` 移入回收站，测试写入真实情报库的示例数据必须在 `finally` 里调用 `ctx.intel.remove_findings/remove_hosts` 清理。

### 8.3 打包（PyInstaller onedir + 全工具随包）
- 执行 `build_exe.bat`（内部调用 `.venv/Scripts/python.exe -X utf8 tools/build_package.py`）。
- 打包前检查：确认没有正在运行的 `NetScope.exe` 锁定 `dist/NetScope`（如有用户正在运行的旧实例，先通过 `CloseMainWindow()` 优雅关闭，禁止强杀导致用户状态未 flush）。
- `tools/build_package.py` 步骤：
  1. 生成 `assets/netscope.ico`（`icons.save_ico`）；
  2. PyInstaller `--onedir --windowed` 输出 `dist/NetScope/NetScope.exe`（收集 `gvm` 子模块与 `lxml`，排除 QtWebEngine 等无关大模块）；
  3. 复制 Nmap 完整运行库到 `dist/NetScope/nmap/`（剔除卸载器与 Zenmap 前端，保留 LICENSE）；
  4. 复制 `tools/nuclei/`（`nuclei.exe` + 官方模板 zip + LICENSE）与 `tools/fscan/`（`fscan.exe` + LICENSE + help）到 `dist/NetScope/tools/`；
  5. 复制 `drivers/npcap-1.83.exe` 与 `使用说明.txt`；
  6. **冻结验证**：运行 `NetScope.exe --self-check`，确认 `nmap_path` 与 nuclei/fscan 指向**包内路径**，10 个页面构造成功；在剔除系统 Nmap PATH 的环境下实测包内 `nmap.exe` ARP 扫描网关、包内 `nuclei -version` 与 `fscan` 运行；
  7. 压缩生成 `dist/NetScope-v<版本>-win64-bundled-Nmap.zip`，旧版本 ZIP 与 `build/` 中间目录移入回收站。

---

## 9. 已知平台坑与排错手册

| 现象 / 坑 | 根因 | 正确处理（已落地位置） |
|---|---|---|
| `ipconfig /all` 中文键名匹配失败、DNS 列表为空 | Python 3.13 UTF-8 模式下 `locale.getpreferredencoding()` 是 utf-8，但中文 Windows 控制台输出 CP936(OEM) | `utils.decode_console`：UTF-8 BOM/严格 UTF-8 → `GetOEMCP()` → `mbcs` 依次尝试 |
| Qt 表格排序时段错误（退出码 139 / `<invalid frame>`） | `NumericItem.__lt__` 调用 `super().__lt__(other)` 在 PySide6 中无限递归撑爆 C 栈 | 自行比较 `UserRole` 值，绝不调用 `super().__lt__` |
| Nmap 漏洞扫描卡 5 分钟不动、超时杀掉后无 XML | `Popen(bufsize=0)` 返回原始 `FileIO`，没有 `.read1()`，读取线程首行抛 `AttributeError` 被吞，stdout 64KB 管道写满把 Nmap 卡死 | 用 `proc.stdout.read(16384)`（无缓冲流 `read` 有数据即返回），读取异常写入日志上报，不静默吞掉 |
| 工具函数在错误工作目录下写 `-oX` 失败 | `cwd` 设为 `C:\Program Files (x86)\Nmap`（普通用户无写权限）且传了相对路径 XML | `-oX` 一律传系统临时目录的**绝对路径**，`cwd` 设 Nmap 目录只是为了加载数据文件 |
| 本机开着 xray 代理时内网 HTTP/TLS 指纹或漏报或全通 | Python `urllib` 自动使用 WinINET 系统代理 `127.0.0.1:10864` | `http_probe.py` 用裸 Socket 直连；Nmap/Nuclei/fscan 直连不走 HTTP 代理环境变量（注意必要时清理子进程 `HTTP_PROXY`） |
| 下载 Npcap 官方安装包报 `CRYPT_E_REVOCATION_OFFLINE` | 当前网络无法访问证书吊销列表服务器 | `curl.exe --ssl-no-revoke` 下载后，**必须用 `Get-AuthenticodeSignature` 验证签名 Valid 且签发者匹配**（Nmap Software LLC） |
| fscan 扫描结果串改或账号被锁 | fscan 默认跑弱口令爆破与 Redis 写利用，且 `-h` 是目标不是帮助 | 强制 `-nobr -noredis`，参数黑名单拦截写入/凭据参数，隔离临时目录与 `-o` JSON |
| 端口扫描偶尔漏掉本机 135/3389 等端口 | 高并发瞬时 SYN 突发被协议栈丢弃；非管理员下 psutil 看不到 SYSTEM 进程的部分监听 socket | 严格滑窗 ≤ 并发数 + 二次复核（半并发长超时） + 本机叠加 `netstat`/监听信息，提示管理员权限更完整 |
| `NetScope.exe` 无法单独拷到桌面运行 | PyInstaller `onedir` 依赖同目录 `_internal` 与随包 `nmap/`、`tools/` | 保持目录结构整体分发，桌面只建快捷方式 |
| 全端口扫描后打开设备分析台，窗口假死数分钟后**自己恢复**（无子进程、无 TCP 连接、CPU 增量极低） | 1) `tested_ports_map` 把 65,531 个 closed 端口永久写入 `port_states`（JSON 膨胀到 7MB）；2) `_load_ports_tab` 在过滤 `only_open` **之前**为全部 65,531 个端口构造 `PortInfo` 并调 `service_name()`；3) `service_name` 未命中时调 `socket.getservbyport()`，在 Windows `WSALookupServiceNextA` + `ReadFile` 中每次阻塞平均 **2.47ms**（65,531 × 2.47ms ≈ **162s**） | 全部改纯内存服务表（一次性加载 `nmap-services` + `drivers\etc\services`）；`port_states` 只为历史已记录端口更新 closed 且非 open 上限 256 条（旧数据 `_load` 自动瘦身）；`load_device` 单次复用 `full` 且先过滤后拼行；信号防抖（v1.2.1，`tests/test_perf_guard.py` 护栏） |
| 抓取正在运行但怀疑假死的 NetScope 线程栈 | Windows 下同用户非管理员进程用 `py-spy` 会报 `拒绝访问 (os error 5)` | 使用管理员权限：`sudo --inline <py-spy.exe路径> dump --native --pid <PID>`；间歇性假死用 `sudo --inline .venv\Scripts\python.exe tools\hang_watchdog.py --pid <PID>` 常驻自动抓栈 |

---

## 10. 多语言（zh-CN / en-US）与 Git 维护规范

### 10.1 多语言架构

**设计取舍**：全项目 UI 文案约 2600+ 处（静态字符串、f-string 动态模板、后端 Finding/OS 文案、多行详情面板），逐处改写为 `T()` 调用不仅改动面巨大，而且容易漏掉数据驱动的表格单元格和拼接文本。因此采用**“Qt 显示边界翻译层 + 三层词典回退 + 局部显式 `tr()`”**方案：

1. **语言代码与优先级**：支持 `zh-CN`（默认中文）、`en-US`（英文）。启动语言优先级：`--lang` 命令行参数 > 环境变量 `NETSCOPE_LANG` > `settings.json` 的 `language` > `i18n.system_default_language()`（调用 Win32 `GetUserDefaultUILanguage()`，中文系统→`zh-CN`，其它→`en-US`）。
2. **运行时切换立即生效**：在【设置与诊断 → 界面语言 / Language】选择后调用 `ctx.set_language(code)` → 后台异步写 `settings.json`（保留用户偏好）→ 发出 `ctx.language_changed` → `MainWindow.rebuild_ui()` 停掉旧页任务/定时器、断开 `ctx` 信号、销毁旧中央控件并**按新语言重建全部 10 个页面**，自动恢复之前所在的 `current_page_key`（窗口位置与滚动偏好之外的页面状态干净重建）。无需重启进程。
3. **显示边界翻译层 `netscope/ui/i18n_qt.py`**：
   - `install_qt_translator()` 在 `QApplication` 创建后、任何窗口构造前调用一次（幂等 `_INSTALLED` 守卫）。
   - 包装 Qt 控件文本入口（构造函数参数、`QLabel/QAbstractButton.setText`、`setToolTip`、`setPlaceholderText`、`setWindowTitle`、`QComboBox.addItem/addItems/setCurrentText`、`QTabWidget.addTab`、`QMenu.addAction`、action 文本、`QListWidgetItem`/`QTreeWidgetItem`/`QTableWidgetItem` 构造与 `setText`、`QTableWidget.setHorizontalHeaderLabels`、`QPlainTextEdit/QTextEdit.setPlainText`、`QStatusBar.showMessage`、`QFormLayout.addRow` 字符串标签、`QMessageBox.information/warning/question/critical` 静态弹窗与实例方法、`QFileDialog` 默认标题/按钮）。语言为 `zh-CN` 时直接透传（零额外开销）；为 `en-US` 时先翻译再写入控件。
   - 自定义绘制文本（`TrafficChart` 图例/坐标、`LogoHeader`、进度标签）不经过 Qt 控件 API，在源码处显式调用 `tr()`。
   - **先翻译、后省略**：`hosts.py`、`vuln_scan.py`、`cli_tools.py` 的 `elidedText` 一律先 `tr()` 再按像素省略，避免中文被截断成带 `…` 的残句导致模板无法命中。
4. **三层翻译回退 `netscope/i18n.py`**（`tr(text)`）：
   - 第 1 层 **整句词典 `TRANSLATIONS`**（精确匹配，含首尾空格保留逻辑）；
   - 第 2 层 **动态模板 `TEMPLATES`**（把 `'{}'` 占位符转为 `(.*?)` 可空惰性正则、`re.DOTALL` 编译，按正则长度降序匹配；捕获到的每组片段递归 `tr(g)` 翻译后再 `out.format(*groups)`，支持相邻 `{}{}` 与多行模板）；
   - 第 3 层 **术语片段 `SEGMENTS`**（最长 key 优先的确定性替换，处理字段标签如 `置信度：`、`状态：` 或编号前缀 `1. …` 等混合串）；
   - 若仍未完全覆盖且含换行符 `\n`，则**逐行递归翻译**再拼接（保留空行）；最后 `_normalize_en_punct()` 把残留全角标点归一化为英文半角标点。
5. **业务逻辑与翻译解耦**：
   - `QComboBox.addItem(text, userData)` 会把中文原文存入自定义角色 `ZH_ROLE`（`Qt.UserRole + 57`）。
   - 业务代码读取下拉框当前值做判断时统一用 `i18n_qt.original_text(combo)`（返回中文原文），`original_text_list_item`/`original_list_item_text` 同理用于列表项。已覆盖 `connections`（状态/进程/协议筛选）、`hosts`（OS 筛选、`[虚拟网卡]` 判断）、`intel_summary`（资产筛选）、`cli_tools`（CLI 下拉参数须传中文值给后端构建器）、`nmap_page`（ping_combo）。
   - `setCurrentText("中文原文")` 在英文界面下若找不到英文文本，会自动回退按 `ZH_ROLE` 匹配中文原文并选中对应项。
6. **词典文件组织**（`netscope/i18n_en.py` 的 `reload()` 按顺序合并：`templates` → `backend` → `core` → `pages` → `extra`，后者覆盖前者）：
   - `i18n_en_core.py`：主窗口、通用控件、授权确认、通用按钮/状态；
   - `i18n_en_pages.py`：10 个业务页面的标签、表头、提示与弹窗文案；
   - `i18n_en_backend.py`：CLI 目录描述/帮助、Nmap 预设、OS 推断、基线审计规则与漏洞标题/描述/修复建议、报告文案；
   - `i18n_en_templates.py`：f-string `{}` 模板；
   - `i18n_en_extra.py`：补充词条（最后合并、优先级最高）。**维护规则：补充词条一律写进已有 dict 字面量或用 `TRANSLATIONS.update({...})` / `TEMPLATES.update({...})` / `SEGMENTS.update({...})`，绝不能在文件后部写第二个同名 `X: dict = {...}` 赋值——那会把前面几百条整体覆盖掉（本次开发实测踩坑并已在 `tests/test_i18n.py` 加数量护栏）。**
7. **Qt 助记符 `&` 与原生语言名称约定**：
   - 英文译文中若出现 `" & "`，Qt 会把 `&` 解释为快捷键助记符并隐藏（界面显示成下划线）。`prepare_translations()` 会自动把译文中的 `" & "` 替换为 `" / "`，并有单元测试强制断言 `TRANSLATIONS` 不含 `" & "`。
   - 语言选择器自身的原生语言名 `"简体中文 (zh-CN)"` 按国际惯例保持原文不翻译；双语标题 `"Language / 界面语言"` 刻意保留双语方便用户在错误语言下也能找到切换入口。
   - **不翻译的内容**：用户自定义备注/名称、Windows 网卡名（如“以太网 2”）、IP/MAC/时间戳、命令行参数（`-sS`、目标 IP）、历史时间线原始记录等动态业务数据（界面框架仍全部翻译）。英文模式下检查脚本实测 1159 条可见文本中除上述 10 条数据/原生语言名外全部英文化，视觉审查脚本对 10 页的 `QPushButton/QLabel` 检查 `cjk_labels=0`。
8. **字体兼容**：英文界面主字体设为 `Segoe UI`，中文为 `Microsoft YaHei UI`，均通过 `QFont.setFamilies` 设置回退字体族，保证未预装中文字体的英文 Windows 也能正常显示（中文用雅黑、英文用 Segoe UI）。

### 10.2 QThread 与异步回调生命周期红线（多语言重建暴露的底层隐患修复）

在开发“切换语言重建页面”时发现：原先 `FunctionWorker`/`StreamProcessWorker` 的 `parent` 设为页面控件，页面被 `deleteLater()` 时若线程尚未跑完（`cancel()` 只置标志不等待），Qt 会直接销毁运行中的子 `QThread`（原生崩溃，全量 pytest 偶发 exit=139 访问违例）。v1.3.0 统一根治：

- `start_function_worker` / `start_stream_worker` 创建 worker 时一律 `parent=None`，由 `AppContext._active_threads` 强引用持有，在 **`QThread.finished`**（`run()` 完全返回之后）再执行 `w.deleteLater()`，并从 `_active_threads` 移除（闭包只持有 `weakref`，不产生引用环）。
- `AppContext` 注册给 `SystemInventory` 的刷新监听器使用 `weakref.ref(self)`，避免 `SystemInventory._listeners` 强引用 `AppContext` 导致其永远无法被回收。
- 后台任务回主线程的统一入口 `_dispatch_intel_done` 与 `submit_findings_and_hosts` 内部回调，在调用 `on_done` 前用 `_callback_target_alive(cb)` 检查绑定方法 `__self__` 与闭包单元格中的所有 `QObject` 是否仍 `shiboken6.isValid`——旧页面已销毁的迟到回调直接丢弃。
- `BasePage.shutdown_for_destroy(wait_budget_ms=1200)`：置 `_tearing_down=True`（`run_task`/`run_process` 的全部回调包装器检查此标志直接短路）→ 停掉页面所有 `QTimer` → `safe_cancel` 全部 worker → 断开其 `result/progress/error/event/line/finished_code` 业务信号（保留 `finished` 自回收连接）→ 在共享时间预算内 `w.wait()` 有限等待。`MainWindow.rebuild_ui()` 在销毁旧页面前逐页调用该方法。

### 10.3 Git 仓库规范

- 仓库位置：项目根目录 `D:\AI_WorkFloder\spaces\2026_12_24_16-57-57`（分支 `main`）。
- 基线提交：`99c1f42 chore: 初始化 git 仓库并提交 v1.2.1 基线`（在 i18n 改造前创建，便于回滚对比）。
- `.gitignore` 忽略：Python 缓存与虚拟环境（`.venv/`、`__pycache__/`、`.pytest_cache/`）、打包产物（`dist/`、`build/`、`tools/NetScope.spec`、生成的 `assets/netscope.ico`）、大体积第三方二进制（`vendor_tools/`、`vendor_drivers/`，由打包/准备脚本下载并校验 SHA256）、本地运行数据与含内网信息的备份/诊断/截图（`backups/`、`diag_dumps/`、`diag_*.txt`、`reports_preview/`、`screenshots/`、`*.log`、`.i18n_*`）及工具本地状态（`.workbuddy/`、IDE 配置、`.DS_Store`、`Thumbs.db`、`*.miora`）。
- 提交纪律：**每完成一次独立修改并验证通过就立即提交**（中文 commit message，建议使用 `feat:` / `fix:` / `docs:` / `test:` / `chore:` 前缀），每次修改同步更新本文档后再提交。

## 11. 变更日志（Changelog）

> 格式约定：每次修改追加一行或一个小节，记录日期、版本、修改范围、关键文件与验证结果。最新记录在最上方。

### v1.3.1 — 2026-12-27（开源合规：去 Npcap 安装器 + 第三方工具检测与独立更新 + 双语 README + GitHub 开源）

- **需求来源**：用户要求开源到 GitHub 并发布 Release，同时明确：
  1. 中英文 README 都要有（**英文为默认 `README.md`，开头带中文版链接**，中文版 `README.zh-CN.md`）；
  2. 去掉内置的 Npcap 安装器；添加启动脚本自动检测本机是否安装了这些工具；
  3. 这些第三方工具可以**独立更新**（新增更新功能）；
  4. 明确声明这些工具**不是项目作者编写的，而是第三方工具**，使用时须遵守各自条款；
  5. 必须符合 Nmap 协议（NPSL），同时保留便携性。
- **合规依据与结论**：
  - Npcap 官方 License（https://npcap.com/license）：“not open source and may not be redistributed or used in other software without special permission”，Nmap 官方建议开源作者让用户从 npcap.com 自行下载。→ **打包产物不再包含 `drivers/npcap-*.exe`**，软件内【设置与诊断】按钮改为“打开 Npcap 官方下载页”（https://npcap.com/#download）；未安装 Npcap 时 Connect 扫描/本机连接查看/漏洞扫描仍可用，仅 ARP/SYN/OS 等受限。
  - NPSL（https://nmap.org/npsl/）第 3 节将“专门执行 Nmap 并解析结果的软件（随 Nmap 一起分发时）”视为衍生作品，要求随附完整源码并满足 GPLv2 条款；第 10 节规定官方 Windows Nmap 构建（含 Npcap）未经许可不得再分发。→ 项目原创代码采用 **GPL-2.0**（`LICENSE` + 官方全文 `LICENSE-GPL-2.0.txt`），所有 release 附带对应源码；`THIRD_PARTY_NOTICES.md` 详细说明。Nuclei/fscan 为 MIT 可再分发，保留各自 LICENSE。
- **新增模块 `netscope/tools_manager.py`**（无 Qt 依赖，可在后台线程调用）：
  - `TOOL_NOTICES` / `tool_notice_rows(lang)`：Nmap（NPSL）、Nuclei（MIT）、fscan（MIT）、Npcap（不可再分发）的“非本项目作者编写”声明、作者、许可链接；
  - `detect_tools()`：自动检测本机 Nmap/Nuclei/fscan 是否安装，返回 `ToolStatus(found, path, source, version, extra)`；来源优先级 `user(custom) > appdata(%APPDATA%\NetScope\tools，独立更新版) > shipped(随包/便携) > local(vendor_tools) > installed(Program Files) > system(PATH) > missing`；Nmap 解析 `--version` 并检查 NSE 数据（`scripts/script.db`、`nmap-service-probes`）；fscan 从 `-help` 横幅 `Fscan 2.2.4` 或 `fscan_version.txt` 读版本；
  - `latest_versions()` / `check_updates()`：GitHub Releases API 查询 Nuclei / fscan / nuclei-templates 最新版本并与本地版本比较（`x.y.z` 语义比较）；
  - `update_nuclei()` / `update_fscan()` / `update_tool(key)`：从官方 GitHub Release 下载 Windows 资产，**强制执行官方 checksums SHA-256 校验**（校验缺失或不符一律拒绝并保留旧版本），Nuclei 解压到 `%APPDATA%\NetScope\tools\nuclei\`，fscan 临时文件 `os.replace` 原子替换到 `%APPDATA%\NetScope\tools\fscan\fscan.exe`（写 `fscan_version.txt`）；Nmap 仅返回官方下载页说明；
  - `_http_download()` 校验 `Content-Length` 并在不一致/异常时自动重试（实测代理下载偶发截断，首次 update_fscan 曾因此 SHA 不符，重试后通过）；
  - `find_nuclei/find_fscan/find_nmap` 将 `%APPDATA%\NetScope\tools\<tool>` 置于随包路径之前，更新后立即生效。
- **UI（`netscope/ui/pages/settings.py`）**：
  - 新增卡片 **“第三方工具检测与独立更新”**：`DataTable`（工具/来源/当前版本/官方最新/可执行文件路径）、汇总文字、进度条、按钮“重新检测工具 / 检查官方更新 / 更新所选工具 / 打开官方 Nmap 下载页”，以及声明文字；页面构造后自动后台检测；
  - Npcap 卡片：移除“安装/修复 Npcap 驱动（随包安装器）”与“验证 Npcap 安装包签名”，改为 **“打开 Npcap 官方下载页”** + 合规说明（`install_npcap` 直接 `webbrowser.open("https://npcap.com/#download")`；`verify_npcap_signature` 随安装器打包逻辑一并删除）；
  - “安全边界与开源许可说明”更新：显式声明 Nmap/Nuclei/fscan/Npcap 为独立第三方工具、非本项目作者编写，说明 Npcap 不再随包与 Nmap NPSL 约束；
  - `i18n_en_extra.py` 补充 40+ 新文案英文译文（含长段声明），删除 `i18n_en_pages.py` 中旧许可段落过时译文；覆盖率回到 98.6%，英文视觉审查 10 页 `cjk_labels=0`。
- **打包与脚本（`tools/build_package.py` 等）**：
  - `bundle_nmap_and_drivers` 不再复制 `vendor_drivers/npcap*.exe`，若旧目录残留 `drivers/` 则清除；`build_verification.json` 增加 `npcap_installer_policy: NOT bundled`；
  - `copy_docs_and_zip` 随包复制 `使用说明.txt`、`THIRD_PARTY_NOTICES.md`、`LICENSE`；启动说明改写（Npcap 不随包、工具更新入口）；
  - 新增 `tools/recycle.py`（跨平台回收站辅助，替换所有本机 `C:\Users\User\.workbuddy\scripts\trash.py` 硬编码）；`tools/hang_watchdog.py` 的 py-spy 路径改为 `Scripts → PATH → %APPDATA%\Python` 查找；
  - `requirements.txt` 补齐 `lxml>=5.0` 并注释打包需 `pyinstaller`。
- **开源文档（新增）**：
  - `README.md`（**默认英文**，第一行 `**English** | [简体中文](README.zh-CN.md)`）：功能、下载、Npcap 说明、第三方工具声明表、工具检测/更新、源码运行、语言、测试、构建、合法使用、许可；`README.zh-CN.md` 为对应中文版（第一行指回英文）；
  - `LICENSE`（项目原创代码 GPL-2.0 声明 + NPSL 关系说明）、`LICENSE-GPL-2.0.txt`（GNU GPLv2 官方全文，来自 SPDX license-list-data）；`THIRD_PARTY_NOTICES.md`（中英文，含 Nmap/Npcap/Nuclei/fscan 许可要点与法律声明）。
- **测试与验证**：
  - 新增 `tests/test_tools_manager.py`（8 项：版本解析比较、第三方声明/许可、来源优先级、detect_tools 字段、check_updates 判定、fscan 校验和失败拒绝安装并保留旧版、Nuclei 更新安装校验、Nmap 返回手动指引）→ 全量 `pytest` **55 passed**（13.06s）。
  - 源码 `--self-check`（v1.3.1）`ok: true`，`ui_check.languages_checked = {'zh-CN': 10/10 ok, 'en-US': 10/10 ok}`，`errors: []`。
  - `ui_visual_review_i18n.py --lang en-US` 退出码 0、10 页 `cjk_labels=0`、标题 `NetScope Network Analysis Workbench v1.3.1`；英文设置页截图确认工具卡片正常（Nuclei 3.11.1 / Nmap 7.98.0 / fscan 2.2.4）。
  - 本地实测 `tools_manager.detect_tools()` + `check_updates()`：Nuclei 3.11.1、fscan 2.2.4 均为最新；`update_fscan` 在临时目录实测下载+校验通过（SHA256 `fd02c672…` 与本地随包一致）。
  - **打包（v1.3.1，237.7 秒）**：`dist\NetScope-v1.3.1-win64-bundled-Nmap.zip` **139.2 MB**（便携目录 337.3 MB）；`testzip` 扫描 1166 个条目确认 `drivers/` 为空、**不含 npcap 安装器**（唯一 npcap 相关命中是 Nmap 自带 `nmap/licenses/WinPcap-license.txt`）；包内已含 `THIRD_PARTY_NOTICES.md` / `LICENSE` / `使用说明.txt`；内置验证 `selfcheck_ok: true`、`npcap_installer_bundled: ""`、随包 Nmap 7.98 ARP 实测成功、Nuclei v3.11.1 / fscan 2.2.4 被冻结程序优先选中、模板 ZIP 14,633 yaml。
  - **冻结版真机双语验证（`tools/verify_frozen_i18n.py`，版本断言改为动态读取 `__version__`，并修复“启动早期临时窗口标题未就绪”导致的偶发误判）**：连续 3 次 `all_ok: true`——默认中文标题 `NetScope 网络分析工作台  v1.3.1`、`--lang en-US` 标题 `NetScope Network Analysis Workbench  v1.3.1`，均响应正常、`WM_CLOSE` 退出码 0；冻结 `--self-check` 双语各 10 页 ok；用户 `settings.json` 前后一致。
  - **GitHub 开源**：创建公开仓库 `Chenghao-Kou/NetScope`，推送 `main`（全部提交）与 tag `v1.3.1`，发布 Release `NetScope v1.3.1`，上传便携 ZIP（不含 Npcap 安装器）+ GitHub 自动生成源码归档；README（英文默认，顶部中文链接）+ README.zh-CN.md。

### v1.3.0 — 2026-12-27（多语言支持 zh-CN / en-US + Git 仓库初始化 + QThread/页面重建生命周期加固）

- **需求来源**：用户要求“创建 git 存储库，每一次修改都进行提交，配置好 .gitignore；同时添加多语言支持（zh-CN / en-US）”。
- **Git 初始化与基线**：
  - 在工程根目录 `git init -b main`，编写完整 `.gitignore`（忽略虚拟环境、打包目录、第三方二进制 `vendor_*`、诊断/备份/日志/截图、`.workbuddy/` 等）。
  - 提交基线 `99c1f42 chore: 初始化 git 仓库并提交 v1.2.1 基线`（共跟踪 62 个源码/测试/脚本/文档文件）。后续每次修改均单独 commit。
- **多语言核心与词典（新增文件）**：
  - `netscope/i18n.py`：`LANG_ZH/LANG_EN`、优先级解析（`--lang` > `NETSCOPE_LANG` > `settings.json` > Win32 系统 UI 语言）、`set_language` 与监听器、`tr()` 三层回退（整句→模板正则→术语片段）+ 多行按行翻译 + 编号前缀回退 + 全角标点归一 + 译文 ` & ` 清理。
  - `netscope/i18n_en.py` 与 `i18n_en_core.py`、`i18n_en_pages.py`、`i18n_en_backend.py`、`i18n_en_templates.py`、`i18n_en_extra.py`：汇总后整句词典 **1700+ 条**、动态模板 **480+ 条**、术语片段 **50+ 条**；修复了 `extra` 中第二个 `TEMPLATES` 赋值覆盖前块的问题，并在测试中加数量断言。
  - `netscope/ui/i18n_qt.py`：Qt 控件文本显示边界统一翻译（含 `setPlainText` 多行详情、`QFormLayout.addRow`、`QMessageBox`、`QFileDialog`、`QComboBox` 等）；`ZH_ROLE` 保存原文 + `original_text()` / `original_list_item_text()` 供业务逻辑读取中文原值；`setCurrentText` 支持中文原文回退匹配。
- **配置、入口、设置页与运行时重建**：
  - `netscope/config.py`：`DEFAULT_SETTINGS` 新增 `"language": "zh-CN"`。
  - `main.py`：新增 `--lang {zh-CN,en-US}` 参数（注入 `NETSCOPE_LANG` 并在 `AppContext` 读取前生效）；`install_qt_translator()` 在任何控件创建前安装；按语言选择字体（`Segoe UI` / `Microsoft YaHei UI` 回退族）；`--self-check` 同步安装词典与翻译层。
  - `netscope/ui/state.py`：`AppContext` 加载并规范化语言、`language_changed = Signal(str)` 信号与 `set_language()`（更新内存与 `i18n`、异步持久化、发信号）；同时落地本节 10.2 的 QThread 去页面 parent 化、弱引用监听、回调存活检查。
  - `netscope/ui/pages/settings.py`：新增“界面语言 / Language”卡片与下拉框（`简体中文 (zh-CN)` / `English (en-US)`），切换立即生效无需重启。
  - `netscope/ui/main_window.py`：抽出 `_build_ui()` / `_connect_ctx()` / `_disconnect_ctx()` / `rebuild_ui()`，监听 `language_changed` 实时重建全部页面并恢复当前页；窗口标题 `tr(APP_TITLE)`；自绘 `LogoHeader` 调用 `tr()`；顶栏 Nmap/Npcap/权限 HTML 状态条片段显式 `tr()`；`rebuild_ui` 使用 `shutdown_for_destroy()`。
- **业务逻辑解耦与英文排版适配**：
  - `connections.py`、`hosts.py`、`intel_summary.py`、`nmap_page.py`、`cli_tools.py`：业务判断读取控件文本处改用 `original_text()` / `original_list_item_text()`（保证英文界面下筛选协议、进程、OS、CLI 下拉参数、Ping 方式与中文界面结果完全一致）。
  - 自绘文本与省略顺序：`widgets.py`（`TrafficChart` 等自绘文字 `tr()`）、`vuln_scan.py`（`_set_progress_text` 先 `tr()` 后 `elidedText`）、`nmap_page.py`（参数预览 `tr('[参数需完善]')` 与 `tr(str(exc))`）。
  - 列宽/紧凑标签微调（避免英文表头被挤成残字）：`dashboard.py`（风险等级列 46→78px）、`finding_widgets.py`（严重度/状态列宽调整、详情字段显式 `_tr()`）、`hosts.py`（置信/匹配与延迟列宽）、`intel_summary.py`（右表与资产表列宽）；`多工具漏洞扫描` 英译采用紧凑 `"Vulnerability Scan"` 避免侧栏截断；`QThread`/`MainWindow` 默认页标题等保持同步。
  - `netscope/selfcheck.py`：自检自动在 `zh-CN` 与 `en-US` 下分别重建主窗口并遍历 10 个页面（仅内存切换 `i18n.set_language` + `win.rebuild_ui()`，不写用户 `settings.json`）。
  - `tools/build_package.py`：把 `netscope.i18n` 及全部词典子模块、`netscope.ui.i18n_qt` 显式加入 PyInstaller `--hidden-import`，确保冻结后词典完整。
- **测试与工具**：
  - 新增 `tests/test_i18n.py`（8 项：代码归一、优先级、监听器通知、词典非空/无 ` & `/模板占位符一致与数量护栏、`tr()` 双语言行为、Qt 边界翻译与 `original_text` 回退与多行 `setPlainText`、运行时切换重建 MainWindow 并切回、跨语言扫描命令参数完全一致）。
  - 新增 `tools/i18n_coverage.py`（词典覆盖率与空译文/重复键静态扫描）、`tools/i18n_ui_check.py`（英文界面全控件中文残留抽查）、`tools/ui_visual_review_i18n.py`（原生 Windows 字体分别渲染 zh-CN / en-US 十页截图并检查每页主按钮数与固定控件零中文残留）。
  - `tests/test_ui_isolation.py` 页面销毁改用 `shutdown_for_destroy()`；`inventory.py` `get_interfaces` 让 `_routes`/`_ipconfig` 共用同一个 0.8s 等待 deadline（消除两次 0.8s 叠加超过 1.6s 护栏的偶发失败）。
- **验证证据**：
  - `pytest tests/ -q` 连续多轮全量通过：**47 passed**（含新增 8 项 i18n 测试），无 exit=139 原生崩溃（修复 QThread parent 后连续 3+2 轮全过）。
  - `main.py --self-check` 与 `main.py --lang en-US --self-check`：均 `ok: true`，`ui_check.languages_checked = {'zh-CN': {'pages': 10, 'ok': True}, 'en-US': {'pages': 10, 'ok': True}}`，`errors: []`，且运行后用户真实 `settings.json` 未被写入 `language`。
  - 原生 Windows 字体视觉审查：`ui_visual_review_i18n.py --lang en-US` 与 `--lang zh-CN` 均 **退出码 0**，10 页 `primary` 主按钮数量严格符合 v1.2.0 规范，英文 10 页所有可见 `QPushButton/QLabel` **零中文残留**（`cjk_labels=0`）；抽查 dashboard/vuln/device/nmap/hosts/intel/cli/settings 截图确认排版清晰无挤压乱码。
  - **打包与冻结版真机双语验证**：
    - 产物：`dist\NetScope-v1.3.0-win64-bundled-Nmap.zip`（140.4 MB）与 `dist\NetScope\NetScope.exe`（便携目录 338.4 MB，含随包 Nmap 7.98 / Nuclei 3.11.1 + 14,633 模板 / fscan 2.2.4 / Npcap 1.83 安装器）；`tools/build_package.py` 已显式加入全部 i18n 隐藏导入，打包过程内置自检 `selfcheck_ok: true`、随包 Nmap ARP 获取网关 MAC 成功（`24:5A:5F:DD:AF:E2`）。
    - 新增 `tools/verify_frozen_i18n.py` 纯 Win32 真机验证（零 PowerShell/编码依赖）：默认启动窗口标题实测 `"NetScope 网络分析工作台  v1.3.0"`，`SendMessageTimeoutW(WM_NULL)` 探测响应正常，`WM_CLOSE` 优雅退出码 **0**；`--lang en-US` 启动窗口标题实测 `"NetScope Network Analysis Workbench  v1.3.0"`，同样响应正常、退出码 **0**。
    - 冻结版 `--lang en-US --self-check`：`rc=0`、`version=1.3.0`、`ok=true`，`languages_checked` 中 zh-CN 与 en-US 各 10 页全部 `ok: true`。
    - 全部验证结束后用户真实 `%APPDATA%\NetScope\settings.json` 的 `language` 字段保持未写入（`before == after == None`），无测试污染。
  - **Git 提交记录**（分支 `main`）：
    - `99c1f42` `chore: 初始化 git 仓库并提交 v1.2.1 基线`
    - `d0d8c46` `feat(i18n): 新增多语言核心、英文词典与 Qt 显示边界翻译层`
    - `1166e13` `feat(i18n): 接入设置页语言切换与运行时界面重建，加固 QThread 生命周期与回调存活检查`
    - `1dadf8b` `chore(release): 升级版本至 v1.3.0，更新开发文档与使用说明（多语言与 Git 规范）`

### v1.2.1 — 2026-12-26（热修复：全端口扫描后设备分析台卡死数分钟又自恢复）
- **事故现象与现场取证**：
  - 用户运行 v1.2.0 对 `192.168.0.102` 做完 `1-65535` 全端口扫描并在设备分析台查看该主机时，界面卡死（15:19:33 实测进程 `Responding=False`，无子进程、无 TCP 连接、3 秒 CPU 增量 0s），约 2 分钟后（15:21:56 前）自行恢复。
  - 现场数据 `%APPDATA%\NetScope\intel_assets.json` 膨胀至 **7,066,843 字节（7.07MB）**，其中仅 `192.168.0.102` 单条记录就占 **4.71MB**（4 个开放端口，但 `port_states` 存有 **65,535 条**记录，其中 `closed` 65,531 条）。
  - 编写基准脚本复现时同样卡死（运行 120s 未完成进入后台），用管理员 `sudo --inline py-spy dump --native` 当场抓到现场：`MainThread` 正在 `socket.getservbyport`（Windows 原生栈 `NtReadFile → ReadFile → WSALookupServiceNextA → getservbyport`）中执行 `ports.py:171` 的 `ServiceDatabase.service_name`（来自 `_load_ports_tab` 的端口遍历）。
  - **看门狗在真实 GUI 进程上的二次实证**：在旧版进程（PID 40100，以管理员身份运行）上挂载 `hang_watchdog.py` 期间，15:32:38 程序再次发生 UI 无响应并自动抓栈。栈显示主线程正在执行 `QTimer::timerEvent → DeviceAnalysisPage._refresh_current_if_idle (device_analysis.py:360) → load_device (:464) → _load_ports_tab (:491) → SERVICE_DB.service_name (ports.py:171) → socket.getservbyport`，同时后台 `FunctionWorker` 正在运行 `start_deep_analysis` 的 Top100 端口扫描（`ns-quickport_*` 线程池在 `select`）——证明**流式扫描事件触发 `intel_changed` → 380ms `reload_timer` 到期即触发一轮 162 秒的 `getservbyport` 卡死**；期间 `CloseMainWindow()` 发送的 `WM_CLOSE` 也因主线程卡在循环里而 15 秒未能处理。最后在备份原始 `intel_assets.json` 到 `backups/intel_assets_pre_v121_*.json` 后用 `sudo` 终止了该卡死旧进程（注意：对管理员权限运行的 NetScope，普通权限终端 `Stop-Process` 会报“拒绝访问”，需管理员权限处理）。
  - 独立计时实测：未命中高端口 `socket.getservbyport` 平均 **2.47ms/次**（2,000 个端口耗时 **4,322ms**）；推算 65,531 个端口单次循环阻塞 **约 162 秒**，与用户“卡死约 2 分钟后自恢复”完全吻合（卡满 162s 后循环跑完自然恢复消息泵，故非永久死锁）。
- **根因链**：
  1. `portscan.py` `_on_done` 把全部 65,535 个测试端口通过 `tested_ports_map` 传给 `intel.ingest_hosts`，`intel.py` 原逻辑给每个未开放端口都新建一条 `closed` 记录写入 `port_states` 且永不清理，落盘 JSON 膨胀到 7MB；
  2. 设备分析台 `_load_ports_tab` 遍历 `pst.keys()`（65,535 个），**在判断 `only_open` 过滤之前**就为 65,531 个 closed 端口构造 `PortInfo` 并调用 `SERVICE_DB.service_name()`；
  3. `ServiceDatabase.service_name` 未命中 `nmap-services` 字典时回退调用阻塞型系统 API `socket.getservbyport()`（Windows Winsock NSP 逐次打开并线性扫描 `drivers\etc\services`），在主线程累计阻塞约 162 秒，远超 Windows 5 秒无响应判定线；
  4. 放大因素：`load_device()` 一次刷新重复调 3 次 `get_host_full()`（每次锁内 deepcopy 65,535 个嵌套 dict）+ 1 次 `analysis_summary()`（全库 deepcopy 7MB 仅为取 `gateway`）；无锁直读 `ctx.intel.records`；`ingest_findings_and_hosts` 绕过防抖直接 `intel_changed.emit()`，`IntelSummaryPage.refresh_all` 无防抖直连并在不可见时也重绘；锁内 `json.dumps(7MB, indent=1)` 落盘。
- **修改文件与内容**：
  - `netscope/__init__.py`：版本号升至 `1.2.1`。
  - `netscope/ports.py`：`ServiceDatabase._load()` 一次性加载随包/系统 `nmap-services` + 操作系统 `System32\drivers\etc\services`（剥离注释）+ `FALLBACK_SERVICES` 到内存 `self._map`；`service_name()` 改为纯内存 `dict.get` O(1) 查询，**彻底删除 `socket.getservbyport()` 调用**；未指定 `nmap_path` 时自动通过 `find_nmap` 定位随包 `nmap-services`。
  - `netscope/intel.py`：新增常量 `MAX_CLOSED_PORT_STATES = 256` 与 `_prune_port_states()`；`ingest_hosts` 只为 `port_states` 已存在的 key 更新 `closed`（不给从未开放过的测试端口新建 closed 记录），循环末尾做有界裁剪；`_load()` 加载时自动执行 `_prune_port_states` 迁移旧数据并标记待写回；`_atomic_write` 改为紧凑 JSON（`separators=(",", ":")`）；新增轻量 `get_network_context()`；`list_devices()` 中 `open_ports` 只计算一次复用。
  - `netscope/ui/pages/device_analysis.py`：`load_device()` 只调一次 `get_host_full` 并把 `full` 传给 `_load_ports_tab` / `_load_diff_tab` / `_load_raw_tab`；改用 `get_network_context()` 取网关；`_load_ports_tab` 使用深拷贝的 `full["port_states"]`（去掉无锁读 `records`）并先按 `only_open`/搜索过滤再拼行，仅在取消“仅看开放端口”时补充少量 closed 状态行；名称/备注输入框获得焦点时后台刷新不覆盖用户正在输入的文本；`done()` 去掉重复 `flush()` 并新增 `on_error` 恢复“一键深度分析”按钮可用。
  - `netscope/ui/state.py`：`ingest_findings_and_hosts` 去掉直接 `intel_changed.emit()`，统一走 `schedule_intel_signal()` 防抖。
  - `netscope/ui/pages/intel_summary.py`：新增 400ms 单发防抖定时器与 `_pending_refresh` 机制，`intel_changed` 统一走防抖，页面不可见时不做无谓表格重建，`on_show` 补刷。
  - `tools/hang_watchdog.py`：新增管理员常驻 GUI 假死看门狗（`SendMessageTimeoutW` 探测 + `py-spy --native` 自动抓栈 + 子进程/TCP/CPU 快照）。
  - `tests/test_perf_guard.py`：新增 4 项性能护栏与回归测试（`service_name` 全 65535 端口遍历 < 1.5s、全端口扫描汇入后 `port_states` 有界且落盘 < 100KB 且差集仍准确、65,535 条旧版膨胀 JSON 加载自动瘦身至 < 300KB、设备分析台面对内存 65,535 条最坏数据默认模式 < 3s 且全部显示模式 < 20s）。
- **追加修改（主线程零 I/O 隔离加固，回应用户“还有不少地方 UI 都可能卡死，有没有把 UI 线程单独剥离出来？”）**：
  - **审计发现的其他主线程阻塞点**：`main_window.refresh_status_badges` 直接 `run_capture([nmap, "--version"], timeout=4)`；`settings.refresh_environment` 直接 `run_capture([nmap,"--version"], timeout=6)` 与 `get_npcap_info()`（内部 `sc.exe query npcap` 子进程）；`HostsPage.load_subnets` / `NmapPage` / `CliToolsPage` / `PortScanPage` 构造时走 `SystemInventory.get_interfaces()` → 未缓存时同步 `route print -4` + `ipconfig /all` 子进程；`AppContext.merge_host / merge_hosts_bulk / ingest_findings_and_hosts` 及 `MainWindow._flush_timer` 在主线程槽函数中同步执行 `intel.ingest_*`（含锁内合并与 `json.dumps` 写盘）；`FindingBrowserWidget.set_status/_remove_selected`、`VulnScanPage._on_scan_done`、`DeviceAnalysisPage` 完成回调、`IntelSummaryPage._reimport_selected_source` 同步写盘/解析报告；`ConsoleWidget.append_lines` 每行 emit 立即 insertText 并对全文重高亮（O(N²) 重排风险）。
  - `netscope/ui/state.py`：新增 `_intel_executor`（单线程 FIFO 后台情报写入队列）与 `_sys_probe_executor`（2 线程后台环境探测池）；新增 `submit_intel_task / flush_intel_async / wait_intel_idle / submit_findings_and_hosts / get_nmap_version_text / get_npcap_info_cached / _safe_emit / _dispatch_intel_done`；`merge_host` / `merge_hosts_bulk` 改为主线程纯内存合并 + 后台异步入库；`ingest_findings_and_hosts` 保留为同步兼容入口；`import concurrent.futures / time / Callable` 与 `get_npcap_info / run_capture` 导入；`shutdown_all` 改为先取消 worker → 等后台队列排空（≤3s）→ 最终 `flush()` → 关闭线程池；`clear_hosts` 加 `_hosts_lock`。
  - `netscope/inventory.py`：`SystemInventory._routes()` 与 `_ipconfig()` 改为陈旧缓存 + 后台刷新（`ns-inventory-refresh` 线程池、20s TTL、首次最多等待 `0.8s` 后返回空列表；新增 `threading / concurrent.futures` 导入、`_routes_lock / _ipconfig_lock / _routes_inflight / _ipconfig_inflight`）。
  - `netscope/ui/main_window.py`：`refresh_status_badges` 改读 `ctx.get_nmap_version_text()` / `ctx.get_npcap_info_cached()` 缓存（未就绪显示“检测中…”），移除 `run_capture` / `get_npcap_info` 导入；`_flush_timer.timeout` 改连 `ctx.flush_intel_async`；订阅 `ctx.env_probe_changed`。
  - `netscope/ui/pages/settings.py`：`refresh_environment` 改读缓存（Npcap 检测中只更新局部标签，不提前 return 以免跳过 CLI 可用性表初始化）；新增 `_force_refresh_environment` 连接“重新检测环境”按钮；页面初始化立即触发一次后台探测；订阅 `ctx.env_probe_changed`；移除 `get_npcap_info` 导入。
  - `netscope/ui/widgets.py`：`ConsoleWidget` 新增 60ms 聚合缓冲 `_buf_timer`、`_flush_buffer`、`_append_lines_now`（`beginEditBlock/endEditBlock` 合并事务、>3000 行自动截断中间并提示）、150ms 搜索高亮防抖 `_hl_timer`、`_schedule_highlight`；新增 `QTimer` 导入。
  - `netscope/ui/pages/device_analysis.py`：基线审计完成回调改 `submit_findings_and_hosts`，一键深度分析完成回调改 `submit_findings_and_hosts(..., on_done=_stored)`；移除已不用的 `json`、`PortInfo` 导入。
  - `netscope/ui/pages/vuln_scan.py`：`_on_scan_done` 最终合并改 `submit_findings_and_hosts`。
  - `netscope/ui/pages/intel_summary.py`：`_reimport_selected_source` 改为 `run_task` 后台执行；订阅 `env_probe_changed` 复用防抖刷新。
  - `netscope/ui/finding_widgets.py`：`set_status` / `_remove_selected` 改为 `submit_intel_task(..., on_done=self._after_intel_write)`。
  - `netscope/intel.py`：`_atomic_write` 临时文件名带 `threading.get_ident()` 防并发写撞名。
  - `tests/test_ui_isolation.py`：新增 5 项 UI 线程隔离护栏测试（`merge_host` < 80ms 且后台 FIFO 落盘可重载、`submit_findings_and_hosts` 回调回主线程且 `new>=1`、静态断言 UI 模块不再持有 `run_capture/get_npcap_info`、`get_interfaces` 首等 < 1.6s、`ConsoleWidget` 5000 行 < 2s 且截断提示存在）。
- **追加修改（第二轮：剩余主线程耗时操作全量剥离，回应用户“那其他的耗时操作都剥离出来了吗？”）**：
  - **再审计又揪出并实测的残留点**：`SettingsPage.refresh_environment` 同步 `check_cli_availability`（15 次 `shutil.which`，322ms）；`VulnScanPage._refresh_tool_pills` 同步 `get_nuclei_templates_status`（`rglob` 14,633 yaml，270ms）；`find_nmap()`/`find_nuclei()`/`find_fscan()` 本地命中前先 `shutil.which` 扫 PATH（`find_nmap` 40ms/次、`find_nuclei/fscan` 40ms×4=160ms）；`SystemInventory` 首次无缓存时 0.8s 同步等待 `route`/`ipconfig` 拖慢 `hosts` 构造 450ms；Nmap 扫描结束主线程读整个 XML + 写历史归档 + 解析、`load_selected_history` 主线程解析历史 XML；8 处导出报告主线程同步生成写盘；`ctx.save_settings()` 主线程 `oui.reload()`（解析 OUI CSV）；设备页 `save_notes`/`record_snapshot` 与情报页清空台账主线程同步写盘；设备页 `_load_ports_tab(only_open=False)` 把 6.5 万条历史“状态追踪”行全部塞入 `QTableWidget`（实测 `DataTable.set_rows(65531)` 需 **9.8s**）。
  - `netscope/utils.py`：`find_nmap` 改为**本地候选（自定义→随包→ProgramFiles）全部未命中才回退 `shutil.which`**（40ms → 0.96ms）。
  - `netscope/vuln_scan.py`：新增 `_find_bundled_tool(exe_name, tool_dir, custom_path)`，`find_nuclei`/`find_fscan` 本地候选（自定义→随包 `tools/`→`vendor_tools`→APP_DATA）命中即返回，PATH 仅兜底（约 80ms → 1.6/1.3ms）。
  - `netscope/inventory.py`：`_routes/_ipconfig/get_interfaces/local_subnets` 新增 `allow_wait: bool = True` 参数；新增 `add_refresh_listener` / `_notify_refresh` / `warm_up_async` / `has_net_context`；后台刷新成功通知监听者。
  - `netscope/ui/state.py`：`import check_cli_availability / get_nuclei_templates_status`；`__init__` 增加 `_cli_cache/_cli_pending/_tpl_cache/_tpl_pending/_oui_info_cache/_oui_pending`，注册 `inventory.add_refresh_listener` → `env_probe_changed` 并 `warm_up_async()`，后台预热 OUI；`save_settings` 改为主线程仅更新内存引用 + 立即 `environment_changed`，settings.json 落盘与 `oui.reload()` 后台执行后发 `env_probe_changed`；新增 `persist_settings_async`、`submit_bg_task`、`get_cli_availability_cached`、`get_nuclei_templates_cached`、`get_oui_info_cached`。
  - `netscope/ui/base_page.py`：新增 `run_export_async(fn, label=, on_success=, on_error=)` 通用后台导出辅助；`export_host_set` 改走它。
  - `netscope/ui/pages/settings.py`：`refresh_environment` 改读 `ctx.get_cli_availability_cached(nmap)`（未就绪表格显示“正在后台检测命令行工具可用性…”）与 `ctx.get_oui_info_cached()`（未就绪显示“OUI 前缀库：正在后台加载…”）；`_force_refresh_environment` 一并 `force=True` 刷新 CLI/OUI；新增 `_reload_oui_async` / `_on_oui_reloaded`；移除 `check_cli_availability` 导入。
  - `netscope/ui/pages/vuln_scan.py`：`_refresh_tool_pills` 改读 `ctx.get_nuclei_templates_cached()`（未就绪显示“官方模板统计中…”），订阅 `env_probe_changed`；模板更新/修改工具路径后 `force=True` 后台重算；保存 OpenVAS 非敏感参数改 `ctx.persist_settings_async()`；移除 `get_nuclei_templates_status` 导入。
  - `netscope/ui/pages/hosts.py`：`load_subnets` 改 `local_subnets(allow_wait=False)`（未就绪显示“正在后台识别本机网段…”占位）；订阅 `env_probe_changed` → `_on_inventory_refreshed` 自动补填；“刷新”按钮改 `_refresh_subnets_async`（置 `_subnets_ready=False` 后强制后台重采）；`_pick_local_ip` 改用 `allow_wait=False`。
  - `netscope/ui/pages/portscan.py` / `cli_tools.py`：构造时 `get_interfaces(allow_wait=False)`，网关未就绪先留空占位（`_gw_autofilled`/`_gw_ready`），订阅 `env_probe_changed` → `_fill_gateway_when_ready` 在用户未手动编辑时自动补填网关。
  - `netscope/ui/pages/nmap_page.py`：`_fill_local_subnet/_fill_local_ip` 改 `allow_wait=False`，未就绪弹“仍在后台识别，请稍候重试”；`_on_nmap_finished` 把读取临时 XML→删除→`save_scan_history` 归档→`parse_nmap_xml` 解析整条链放到 `run_task(work)` 后台 worker，`_finish_with_report(report, code, elapsed, cancelled)` 只做主线程渲染；`load_selected_history` 改 `run_task` 后台解析；`export_report` 改 `run_export_async`。
  - `netscope/ui/pages/device_analysis.py`：`export_device` 改 `run_export_async`；`save_notes`/`record_snapshot` 改 `ctx.submit_intel_task(..., on_done=...)` 后台队列；`_load_ports_tab` 历史状态追踪行限制最多 `MAX_TRACE_ROWS = 500` 条并按时间倒序，计数标签显示“历史状态追踪共 N 条，仅展示最近 500 条”。
  - `netscope/ui/pages/intel_summary.py`：`export_report`、`_export_selected_asset` 改 `run_export_async`（综合报告的 `analysis_summary/list_devices/list_findings` 统计与 HTML 拼装全在后台 worker）；`_clear_findings`/`_clear_all` 改 `submit_intel_task`。
  - `netscope/ui/pages/connections.py` / `hosts.py` / `portscan.py` 的 `_export` 与 `netscope/ui/finding_widgets.py` 的 `export_filtered` 全部改后台 worker（不可变列表快照）。
  - `tests/test_ui_isolation.py` 由 5 项扩至 9 项：新增 `test_inventory_ui_calls_never_wait`、`test_tool_path_lookup_fast`、`test_export_helper_exists_and_pages_use_async_exports`、`test_all_pages_construct_fast`；`tests/test_perf_guard.py` 的极端 6.5 万行测试加强为 `< 3s` + 行数 ≤ 510 + 含“仅展示最近”提示。
  - 新增基准脚本 `tools/bench_ui_thread_ops.py`（量化各主线程操作耗时）、`tools/bench_ports_tab.py`。
- **验证证据**：
  - 源码 `pytest tests/ -v`：第一轮 30 passed（17.76s）；主线程隔离加固后全量 **35 passed**（14.44s）；第二轮全量剥离后 **39 passed**（7.64s，含 `test_perf_guard.py` 4 项 + `test_ui_isolation.py` 9 项 + 原有 26 项）。
  - 源码 `python main.py --self-check`：退出码 0，`errors: []`。
  - 页面构造实测（`tools/bench_ui_thread_ops.py`）：10 页同步构造合计 **1874.1ms → 264.6ms**（`settings` 814.6→11.9ms、`hosts` 450.1→63.1ms、`vuln` 409.1→15.6ms、`cli` 81.4→47.1ms）；`find_nmap` 40→0.96ms、`find_nuclei/fscan` 约 80→1.6/1.3ms；极端 6.5 万条历史状态端口 `_load_ports_tab(only_open=False)` 从约 20s 降到 <1s（限 500 追踪行）。
  - **第二轮重打包与冻结验证**（清空旧 `dist/NetScope` 与旧 ZIP 入回收站后，`tools/build_package.py` 总耗时 **163.1 秒**）：`NetScope.exe` 10.97MB，冻结自检 `selfcheck_ok=true` 且 10 页全部构造；随包 Nmap 7.98 ARP 实测网关 `192.168.0.1` 成功（MAC `24:5A:5F:DD:AF:E2`、TP-Link）；随包 Nuclei v3.11.1 / fscan 2.2.4（`-nobr/-noredis`）均被冻结程序优先选中且 `used_by_selfcheck=true`；模板 ZIP 14,633 个 yaml；产物 `dist/NetScope-v1.2.1-win64-bundled-Nmap.zip` **147,035,082 字节（140.2MB）** + `dist/NetScope/` 338.3MB；冻结 GUI 冒烟（`tools/verify_frozen_gui.py`）标题 `NetScope 网络分析工作台  v1.2.1`、运行 6 秒存活、`WM_CLOSE` 退出码 0、`errors.log` 2882→2882 无新增；`build/` 缓存已通过 `trash.py` 移入回收站。
  - **真实膨胀数据验收（`tools/verify_v121_real_data.py`，用备份的 6.74MB 旧数据副本）**：
    - 加载并迁移耗时 116.7ms；`192.168.0.102` 的 `port_states` 从 **65,535 条瘦身至 260 条**；开放端口 `[35271, 45061, 46445, 62110]` 完整保留；
    - `flush()` 后文件从 **6.74 MB 降至 256.7 KB（3.72%）**；
    - 设备分析台 `focus_device('192.168.0.102')` 耗时 **10.3ms**（修复前此处会阻塞约 162 秒）。
  - **打包与冻结版真机验证**：
    - 首次打包尝试因 PyInstaller 清理旧 `dist/NetScope`（1118 个文件）触发沙箱批量删除拦截而失败（非代码问题）；按用户习惯用 `trash.py` 将旧 `dist/NetScope` 移入回收站后重跑打包成功；
    - `tools/build_package.py` 全流程 **123.0 秒**：`NetScope.exe` 10.96 MB，冻结自检 `ok=True` 且 10 个页面全部构造；随包 Nmap 7.98 纯净 PATH 下 ARP 实测网关 `192.168.0.1` 成功（MAC `24:5A:5F:DD:AF:E2`、TP-Link）；随包 Nuclei v3.11.1、fscan 2.2.4（`-nobr/-noredis`）均被冻结程序优先选中；模板 ZIP 14,633 个 yaml；
    - 产物：`dist/NetScope-v1.2.1-win64-bundled-Nmap.zip`（**140.2 MB**）与 `dist/NetScope/`（338.3 MB，`使用说明.txt` 已更新为 v1.2.1）；
    - **真实情报库自动迁移实证**：启动加载真实 `%APPDATA%\NetScope\intel_assets.json` 后自动瘦身：`6,766,964 字节 → 262,850 字节`，16 台设备记录完整，`192.168.0.102` 的 `port_states` 65,535→260、4 个开放端口不变，`timeline=2`、`snapshots=9`，自定义名称/备注（`192.168.0.1 主路由设备`）均保留；
    - 冻结 GUI 真机冒烟（`tools/verify_frozen_gui.py`）：窗口标题 `NetScope 网络分析工作台  v1.2.1` 正常弹出，运行 6 秒存活，`WM_CLOSE` 优雅退出返回码 0，`errors.log` 大小 2882→2882 无新增异常；
    - 旧版 `dist/NetScope-v1.2.0-win64-bundled-Nmap.zip` 已通过 `trash.py` 移入回收站。

### v1.2.0 — 2026-12-26（文档与注释维护制度 + 全局 UI 视觉层级重构）
- **背景**：用户反馈 UI “看起来比较混乱，没有重点”，并明确要求：维护好开发文档、保证每次修改之后都更新文档、代码注释必须写、代码由 AI 独立编写维护。
- **制度固化**：
  - 新建 `DEVELOPMENT.md`（本文件）与 `.workbuddy/memory/MEMORY.md`，并通过 MemoryUpdate 写入云端长期记忆。
  - 新增 UI 规范守护单测 `tests/test_ui_rules.py`（4 项测试：每页 ≤1 个可见 primary 且分组完整、CollapsibleSection 折叠与摘要、EngineCard 勾选态与四元组契约、NumericItem 不递归排序与选中保持），以后每次改 UI 可用 pytest 自动拦截违规。
- **UI 重构详情**：
  - `theme.py`：全面重写色板与 QSS——底色分层（`BG #0b1220` / 侧栏 `#0d1626` / 顶栏 `#0e1829` / `Card #131e30` 纯色）、边框淡化为 `rgba(148,163,184,0.09)`；`primary` 改为纯色 `#2563eb` 白字（去掉蓝青渐变），`ghost` 改为透明底灰蓝字 `#94a3b8`（不再亮蓝）；表头灰蓝 `#94a8c4`；标签页改为现代下划线样式；自绘复选框改为蓝底白勾；`QPushButton::menu-indicator` 预留右侧位置。
  - `widgets.py`：`make_button` 图标按按钮等级着色；`StatCard` 数值默认近白 `#f1f5f9` 并新增 `set_value_color()` 仅在告警时使用；`ConsoleWidget` 工具栏改 ghost；`TrafficChart` 改柔和蓝紫配色；新增 `CollapsibleSection` 与 `EngineCard`。
  - `main_window.py`：侧栏改为 4 组分组导航（`NAV_GROUPS`，情报汇总中心提至第 2 位）+ 左侧 3px 蓝色选中竖条；去掉侧栏底部重复的环境状态卡；Logo 行收窄并把收起按钮改为小 ghost 按钮；顶栏左侧为唯一页面标题/副标题（从当前页 `page_title/page_subtitle` 读取），右侧环境状态合并为单个可点击的 `EnvStatusChip`（点击跳设置页）；状态栏新增可点击情报摘要按钮（情报设备数与待处理风险数实时更新）。
  - `dashboard.py`：彻底重排为“顶部态势焦点卡（3 个大数字内联 + 三步快速开始引导）+ 左侧大吞吐图与内联连接统计 + 右侧重点关注 Tab（安全风险 / 进程连接排行 / 状态分布）”；删除重复的 6 张彩色 StatCard 与环境状态胶囊。
  - `pages/vuln_scan.py`：删除引擎复选框 GroupBox 与独立引擎状态卡两套重复 UI，合并为 6 张 `EngineCard`；删除参数区外层 QScrollArea；高级参数全部移入默认收起的 `CollapsibleSection`（动态摘要）；OpenVAS 参数仅在勾选时整框展开；固定单行操作栏（唯一 primary + 停止 + 进度条 + 省略进度文字 + ghost 导入）；下方风险结果区占据主要高度。
  - `hosts.py`：扫描配置压缩为左网段列表 + 右目标/模式/导出一行下拉 + 单行进度 + 高级折叠面板；`MODE_CHOICES` 显示文案精简；网段列表文案改短并关闭横向滚动条（详情进 tooltip）；导出改 `QPushButton.setMenu()` 下拉。
  - `device_analysis.py`：合并顶部 3 行操作卡与 KPI 卡为一张 focusCard 头部卡；仅保留“一键深度分析”为 primary；低危/提示胶囊改用 muted 色。
  - `intel_summary.py`：3 排顶部按钮压缩为 1 行（导出收进下拉菜单）；6 张彩色 KPI 改为 4 张核心卡（风险仅在非零时变黄/红）；修复端口 Top 与风险设备小表列宽挤压。
  - `portscan.py` / `nmap_page.py`：端口性能选项收入高级折叠；Nmap 左侧 7 个扫描技术改 4×2 网格、高级参数统一收入一个 `CollapsibleSection`、左侧限宽（360–412px）保证右侧结果区为主。
  - `cli_tools.py` / `cli_catalog.py`：表单标签精简并固定 122px 单行省略（不再折行）；首次打开 Ping 默认预填网关使预览立即可用；未主动点击运行前不弹黄色参数警告；警告 label 为空时隐藏；按钮改 ghost。
  - `connections.py` / `settings.py` / `nse_dialog.py`：清理多余 primary（连接页手动刷新、设置页 3 个按钮、脚本选择器的“仅勾选当前类别”改次级）；`inventory.py` UDP 无连接状态显示 `—` 避免与协议列重复。
- **代码注释补齐**：为 `http_probe.py`、`vuln_native.py`、`openvas_client.py`、`intel.py`、`vuln_scan.py`、`intel_reports.py`、`models.py`、`cli_catalog.py`、`finding_widgets.py` 及本次全部新增/重写 UI 模块补齐中文模块 docstring、公开类/函数 docstring 和关键非直觉逻辑（绕过系统代理原因、fscan protocol 字段歧义、GMP 202 与 PSK 参数陷阱、管道 `read` 防死锁、情报快照 tested_ports 语义、风险复现状态机、PySide6 `super().__lt__` 栈溢出等）的行内说明。
- **验证结果**（打包前源码阶段）：
  - 单元测试：**26 passed**（原 22 项 + 新 UI 规范 4 项，3.76s），10 页面 `--self-check` 返回 `ok: True`。
  - 全页面视觉审查（`tools/ui_visual_review.py`）：10 页全部在 1440×900 下真实字体渲染成功，人工逐张检查并迭代修复了初版挤压/省略/重叠问题；自动检查确认每页可见 primary 数与预期完全一致（dashboard/intel/hosts/device/ports/vuln/nmap/cli 各 1 个，connections/settings 各 0 个），`errors` 为空。截图位于 `screenshots/v12_*.png`。
  - 真实网络端到端回归：`tools/ui_e2e_v2_test.py` 全绿（自动收集 16 台设备、四引擎并发截图确认 NSE 与 Nuclei 运行中而基线与 fscan 已完成、OpenVAS XML 导入合并与清理、MITRE 查询 CVSS 7.5、网关深度分析、跨页跳转、报告导出均通过）；`tools/ui_e2e_test.py` 全绿（真实内网发现 4 台、端口扫描、Nmap 服务识别与 CLI Ping 全通过，`unhandled_errors` 为空）。
  - **打包与冻结验证**：
    - 打包前通过 `CloseMainWindow()` 优雅关闭用户正在运行的旧 v1.1.0 进程（PID 26704），未强杀、未丢情报；
    - `tools/build_package.py` 全流程 140.2 秒完成：冻结版自检 `ok=True`、使用随包 Nmap（`nmap/nmap.exe`）且 10 个页面全部构造成功；随包 Nmap 纯净 PATH ARP 实测网关成功（MAC `24:5A:5F:DD:AF:E2`、TP-Link 厂商）；随包 Nuclei `v3.11.1` 与 fscan 自检通过且被冻结程序优先调用；模板压缩包内含 14,633 个 yaml；
    - 产物：`dist/NetScope-v1.2.0-win64-bundled-Nmap.zip`（140.2 MB）与 `dist/NetScope/` 目录（338.3 MB），便携目录内 `使用说明.txt` 已同步为 v1.2.0 版；
    - 冻结 GUI 真机冒烟（`tools/verify_frozen_gui.py`）：窗口标题 `NetScope 网络分析工作台  v1.2.0` 正常弹出，运行 6 秒存活，`WM_CLOSE` 优雅退出返回码 0，`errors.log` 字节数无增长（2882 → 2882）；
    - 旧版 `NetScope-v1.1.0-*.zip` 与 PyInstaller 中间目录 `build/` 已通过 `trash.py` 移入回收站。

### v1.1.0 — 2026-12-25（多引擎漏洞扫描 + 设备分析台 + 情报汇总中心）
- 新增后端：`http_probe.py`（绕过代理原始 HTTP/TLS 探测与 DER 证书解析）、`vuln_native.py`（原生基线审计）、`openvas_client.py`（GMP 在线 + XML 导入）、`vuln_scan.py`（Nmap NSE + 原生 + Nuclei + fscan + OpenVAS + vulners 编排与去重、MITRE CVE 查询）、`intel.py`（IntelEngine 持久化情报池）、`intel_reports.py`（综合分析与设备 HTML/JSON/CSV 报告）。
- 新增 UI：`pages/vuln_scan.py`、`pages/device_analysis.py`、`pages/intel_summary.py`、`finding_widgets.py`，主窗口扩展为 10 页，接入 `AppContext.intel` 与跨页跳转信号。
- 随包捆绑：Nuclei 3.11.1（SHA256 校验）+ 官方 v10.5.4 模板压缩包（14,633 个模板，首启自动解压）+ fscan 2.2.4（强制 `-nobr -noredis` 与参数黑名单）+ MIT 许可证。
- 踩坑修复：`Popen(bufsize=0)` 无 `read1` 导致管道死锁（改用 `read(16384)`）；fscan `details.protocol` 是应用协议不能写入传输层 `protocol`；NSE `external` 类别必须排除防隐私外发；慢 NSE 脚本默认排除 + 12 台分批边扫边入库。
- 验证：22 项单测通过；四引擎并发真实端到端测试通过（运行第 6 秒截图确认真实并行）；模板自动解压模拟新电脑验证通过；v1.1.0 便携 ZIP（140.2 MB）打包与冻结自检通过。

### v1.0.0 — 2026-12-24（首个打包版本）
- 实现 PySide6 深色原生桌面：仪表盘、连接与接口、内网主机发现、端口扫描器、Nmap 工作台（预设/脚本库/XML/报告导出）、命令行工具箱、设置与诊断共 7 页。
- 打包随附 Nmap 7.98 便携目录与官方签名 Npcap 1.83 安装器。
- 踩坑修复：`NumericItem.__lt__` 递归崩溃、Windows OEM GBK 解码、`timing` 裸 `T` 前缀处理、滑动窗口端口扫描二次复核、本机 MAC 补全。
