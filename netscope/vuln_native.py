"""自研原生安全基线审计引擎（多工具漏洞扫描中的 baseline 引擎）。

检测范围（全部只读、零破坏）：
- 未授权访问：Redis（仅 PING）、Memcached（stats）、Docker API（GET /version）、Elasticsearch（GET /）、ZooKeeper（ruok）；
- 明文与弱配置：FTP 明文/匿名（验证成功立即 QUIT，不列目录）与 AUTH TLS 支持、Telnet 管理暴露、MySQL 握手版本与 EOL 提醒；
- 传输加密：证书过期/自签/域名不匹配（系统信任链校验）、TLS 1.0/1.1 旧协议握手实测、弱加密套件；
- Web 基线：HTTP 安全响应头缺失（聚合成一条可执行建议）、TRACE 随机标记回显确认。

所有发现统一返回 Finding 对象，工具标签为 "原生基线/TLS 审计"，供 vuln_scan 与其他引擎交叉合并。
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import time
from dataclasses import dataclass, field

from .http_probe import http_request_raw, parse_certificate_info, probe_tls_handshake, verify_certificate_strict
from .models import Finding, PortInfo, normalize_severity
from .ports import SERVICE_DB

SEV_UP = {"info": "low", "low": "medium", "medium": "high", "high": "critical", "critical": "critical"}

COMMON_HTTP_PORTS = {80, 81, 88, 3000, 5000, 5601, 7001, 8000, 8008, 8009, 8010, 8080, 8081, 8082, 8086, 8088, 8090, 8161, 8180, 8181, 8443, 8888, 9000, 9001, 9090, 9091, 9200, 9443, 10000}
COMMON_TLS_PORTS = {443, 465, 636, 853, 993, 995, 2376, 8443, 9443, 6443}
NON_HTTP_SERVICES = {"ssh", "msrpc", "microsoft-ds", "netbios-ssn", "mysql", "postgresql", "ms-sql-s", "smtp", "ftp", "pop3", "imap", "domain", "redis", "vnc"}


@dataclass
class NativeAuditResult:
    findings: list[Finding] = field(default_factory=list)
    enriched_ports: list[PortInfo] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    checked_ports: int = 0


def _mk(
    host: str,
    port: int,
    title: str,
    severity: str,
    canonical: str,
    evidence: str,
    remediation: str,
    description: str = "",
    confidence: str = "确认",
    cve_ids: list[str] | None = None,
    rule_id: str = "",
    cvss: float | None = None,
    refs: list[str] | None = None,
    service: str = "",
) -> Finding:
    return Finding(
        host=host,
        port=port,
        protocol="tcp",
        title=title,
        severity=severity,
        canonical=canonical,
        rule_id=rule_id or canonical.replace(":", "-"),
        cvss=cvss,
        service=service,
        cve_ids=cve_ids or [],
        tools=["原生基线/TLS 审计"],
        tool_evidence={"原生基线/TLS 审计": evidence[:3000]},
        description=description or title,
        remediation=remediation,
        confidence=confidence,
        references=refs or [],
    )


def _tcp_exchange(ip: str, port: int, payload: bytes, timeout: float, read_first: bool = False) -> tuple[bytes, bytes]:
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect((ip, port))
        first = b""
        if read_first:
            try:
                first = s.recv(1024)
            except OSError:
                first = b""
        reply = b""
        if payload:
            s.sendall(payload)
            try:
                reply = s.recv(1024)
            except socket.timeout:
                reply = b""
        return first, reply
    except OSError:
        return b"", b""
    finally:
        try:
            s.close()
        except OSError:
            pass


def _ftp_audit(ip: str, port: int, timeout: float, is_public: bool) -> list[Finding]:
    """FTP 基线审计：检测明文 banner、匿名登录（仅 USER/PASS 验证后立即 QUIT，不执行 LIST）与 AUTH TLS 能力。"""

    findings: list[Finding] = []
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect((ip, port))
        def recv_line() -> str:
            buf = bytearray()
            try:
                while len(buf) < 2048:
                    b = s.recv(1)
                    if not b:
                        break
                    buf.extend(b)
                    if bytes(buf).endswith(b"\n"):
                        # 可能有多行 FTP 220- 响应，简单再读一次非阻塞略过
                        break
            except OSError:
                pass
            return bytes(buf).decode("utf-8", errors="ignore").strip()

        def send_line(line: str) -> str:
            try:
                s.sendall(line.encode("ascii") + b"\r\n")
            except OSError:
                return ""
            return recv_line()

        banner = recv_line()
        auth_tls = send_line("AUTH TLS")
        user_anon = send_line("USER anonymous")
        anon_allowed = False
        pass_resp = ""
        if user_anon.startswith("331"):
            pass_resp = send_line("PASS netscope-audit@localhost")
            anon_allowed = pass_resp.startswith("230")
        try:
            send_line("QUIT")
        except Exception:
            pass

        if anon_allowed:
            sev = SEV_UP["high"] if is_public else "medium"
            sev = "high" if is_public else "medium"
            findings.append(_mk(
                ip, port,
                "FTP 允许匿名登录访问",
                sev,
                "ftp:anonymous-login",
                f"服务端 Banner: {banner}\n发送 USER anonymous 响应: {user_anon}\n登录验证响应: {pass_resp}（230 登录成功，测试后立即退出，未读取任何目录）",
                "关闭 FTP 匿名账户（禁用 anonymous / ftp 映射），改用账号密码或 SFTP 传输，并限制来源网段。",
                description="服务器接受了 anonymous 匿名账户登录（FTP 230 响应）。匿名 FTP 常被用于未授权文件读取或写入托管。",
                confidence="确认",
                service="ftp",
            ))
        if banner.startswith("220") and not auth_tls.startswith("234"):
            findings.append(_mk(
                ip, port,
                "FTP 服务不支持 AUTH TLS 加密传输",
                "low" if not is_public else "medium",
                "ftp:no-tls",
                f"Banner: {banner}\nAUTH TLS 响应: {auth_tls or '无响应/拒绝'}",
                "启用 FTPS（explicit TLS）或改用 SFTP（SSH 文件传输）替代明文 FTP，避免账号密码与文件内容在网络上明文传输。",
                description="明文 FTP 未开启 TLS 加密能力，凭据与文件内容以明文传输（内网仅作弱提示，公网风险更高）。",
                confidence="确认",
                service="ftp",
            ))
    except OSError:
        pass
    finally:
        try:
            s.close()
        except OSError:
            pass
    return findings


def _mysql_version_from_banner(raw: bytes) -> str:
    # MySQL 协议握手包：3字节长度 + 1字节序号 + 1字节 protocol(0x0a) + NUL 结尾版本字符串
    if len(raw) > 12 and raw[4] == 10:
        end = raw.find(b"\x00", 5)
        if 5 < end < 80:
            ver = raw[5:end].decode("ascii", errors="ignore").strip()
            if re.fullmatch(r"[0-9A-Za-z._-]+", ver):
                return ver
    # 纯文本兜底
    m = re.search(r"(\d+\.\d+\.\d+[^\x00-\x1f\s]{0,20})", raw.decode("latin1", errors="ignore")[:120])
    return m.group(1) if m else ""


def audit_host_ports(
    host: str,
    open_ports: list[PortInfo],
    hostname: str = "",
    timeout: float = 2.0,
    cancel_event=None,
) -> NativeAuditResult:
    """对单台主机的已知开放端口执行原生基线审计。

    参数:
        host: 目标 IP；open_ports: 已确认或待探测的开放端口 PortInfo 列表（仅处理 state 以 open 开头的项）；
        timeout: 单次 Socket 读写超时秒数；cancel_event: 外部取消信号（线程 Event）。
    返回:
        NativeAuditResult，包含风险列表、补充指纹后的端口列表与执行备注。所有操作均为只读，不写目标数据。
    """
    result = NativeAuditResult()
    try:
        ip_obj = ipaddress_ip(host)
        is_public = not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)
    except Exception:
        is_public = False

    ports = sorted({p.port: p for p in open_ports if p.state.startswith("open")}.values(), key=lambda x: x.port)
    result.checked_ports = len(ports)

    def emit(f: Finding) -> None:
        result.findings.append(f)

    tls_done: set[int] = set()
    http_done: set[int] = set()

    for p in ports:
        if cancel_event is not None and cancel_event.is_set():
            break
        port = p.port
        svc = (p.service or "").lower()
        extra = (p.version_text or "") + " " + (p.banner or "")
        timeout_s = max(1.0, min(timeout, 5.0))

        # ---- 1. 高危未授权与暴露面服务确认 ----
        if port == 6379 or "redis" in svc:
            _f, reply = _tcp_exchange(host, port, b"*1\r\n$4\r\nPING\r\n", timeout_s)
            if b"+PONG" in reply:
                emit(_mk(
                    host, port, "Redis 未授权访问（无需认证即可执行命令）",
                    "critical" if is_public else "high", "exposure:redis-unauth",
                    f"发送标准 RESP PING 命令，服务未经任何认证直接返回：{reply.decode('utf-8', errors='replace').strip()[:80]}\n（审计仅发送 PING，未读取或写入任何键）",
                    "设置强密码（requirepass / ACL）、bind 仅绑定内网或 127.0.0.1 地址、开启防火墙限制 6379 来源，严禁将未认证 Redis 暴露到公网。",
                    description="Redis 在没有认证的情况下执行了 PING 命令并返回 +PONG，攻击者可直接连接读写数据，历史配合主从复制或写文件危害极大。",
                    service="redis",
                ))
            elif reply.startswith(b"-NOAUTH"):
                result.notes.append(f"{host}:{port} Redis 已启用认证（返回 NOAUTH）")

        if port == 11211 or "memcached" in svc:
            _f, reply = _tcp_exchange(host, port, b"version\r\n", timeout_s)
            if reply.startswith(b"VERSION"):
                emit(_mk(
                    host, port, "Memcached 未授权访问暴露",
                    "high" if is_public else "medium", "exposure:memcached-unauth",
                    f"未认证发送 version 命令，服务返回：{reply.decode('utf-8', errors='ignore').strip()[:80]}",
                    "将 Memcached 绑定到 127.0.0.1（-l 参数）或通过防火墙限制访问，启用 SASL 认证，切勿暴露公网（易被用于 UDP 反射放大攻击）。",
                    service="memcached",
                ))

        if port == 2181 or "zookeeper" in svc:
            _f, reply = _tcp_exchange(host, port, b"ruok", timeout_s)
            if b"imok" in reply:
                emit(_mk(
                    host, port, "ZooKeeper 四字命令未限制来源（ruok 探测成功）",
                    "medium", "exposure:zookeeper-4lw",
                    f"发送 ruok 四字命令，未认证返回：{reply.decode('utf-8', errors='ignore').strip()[:40]}",
                    "配置 4lw.commands.whitelist 限制允许的指令，并通过防火墙/ACL 限制 2181 端口仅允许集群节点与管理网段访问。",
                    service="zookeeper",
                ))

        if port == 2375:
            resp = http_request_raw(host, port, "GET", "/version", use_ssl=False, timeout=timeout_s, max_bytes=16384)
            if resp.ok and resp.status_code == 200 and (b'"ApiVersion"' in resp.body or b'"GitCommit"' in resp.body):
                emit(_mk(
                    host, port, "Docker Remote API 未授权访问（2375 明文管理接口）",
                    "critical" if is_public else "high", "exposure:docker-api-unauth",
                    f"GET /version 未带任何认证返回 HTTP 200：{resp.body.decode('utf-8', errors='ignore')[:220]}",
                    "立即关闭 Docker daemon 的 tcp://0.0.0.0:2375 监听，改用本地 unix socket、SSH 加密连接或配置 TLS 双向证书认证（--tlsverify）并配合防火墙。",
                    description="未认证的 Docker 2375 远程 API 可直接控制宿主机容器（挂载宿主机根目录即可获得宿主机最高权限），属于严重暴露风险。",
                    service="docker",
                ))

        if port == 9200:
            resp = http_request_raw(host, port, "GET", "/", use_ssl=False, timeout=timeout_s, max_bytes=16384)
            if resp.ok and resp.status_code == 200 and b'"cluster_name"' in resp.body and b'"tagline"' in resp.body:
                emit(_mk(
                    host, port, "Elasticsearch 集群接口未授权访问",
                    "critical" if is_public else "high", "exposure:elasticsearch-unauth",
                    f"GET / 未认证直接返回集群元数据：{resp.body.decode('utf-8', errors='ignore')[:260]}",
                    "启用 Elasticsearch 安全认证（xpack.security.enabled: true）并配置 HTTPS，通过防火墙限制 9200 端口仅允许应用服务器访问。",
                    service="elasticsearch",
                ))

        if port == 21 or svc == "ftp":
            for f in _ftp_audit(host, port, timeout_s, is_public):
                emit(f)

        if port == 23 or svc == "telnet":
            emit(_mk(
                host, port, "Telnet 明文远程管理服务暴露",
                "high" if is_public else "medium", "service:cleartext-telnet",
                f"TCP/23 服务开放（{svc or 'telnet'}）。探测横幅：{p.banner or '等待连接握手未返回横幅'}",
                "停用 Telnet 服务，改用 SSH 远程管理；如为老旧嵌入式设备不支持 SSH，应通过专用管理 VLAN 与 ACL 严格隔离。",
                description="Telnet 使用明文协议传输用户名、密码和会话内容，极易在内网被嗅探劫持。",
                confidence="确认（端口开放）",
                service="telnet",
            ))

        if port == 3306 or "mysql" in svc:
            first, _ = _tcp_exchange(host, port, b"", timeout_s, read_first=True)
            ver = _mysql_version_from_banner(first)
            if ver and "mariadb" not in ver.lower():
                ep = PortInfo(port=port, protocol="tcp", state="open", service="mysql", product="MySQL", version=ver, source="baseline")
                result.enriched_ports.append(ep)
                if ver.startswith("5.5.") or ver.startswith("5.6."):
                    eol_date = "2018-12" if ver.startswith("5.5.") else "2021-02"
                    emit(_mk(
                        host, port, f"MySQL {ver} 已结束官方生命周期支持 (EOL)",
                        "medium", f"eol:mysql-{ver.split('.')[1]}",
                        f"MySQL 握手包返回服务端版本字符串：{ver}。官方支持已于 {eol_date} 结束。",
                        "升级到仍处于官方支持期内的 MySQL 8.0/8.4 LTS 等受支持版本，升级前做好全量备份与兼容性测试。",
                        description="已停止官方支持的软件版本不再获得安全补丁，存在持续累积的已知漏洞风险。",
                        confidence="确认（版本 Banner）",
                        service="mysql",
                    ))

        # ---- 2. TLS 证书与协议安全审计 ----
        is_tls_port = port in COMMON_TLS_PORTS or any(k in svc for k in ("https", "ssl", "imaps", "smtps", "ldaps"))
        if is_tls_port:
            tls_done.add(port)
            base = probe_tls_handshake(host, port, min_version=ssl.TLSVersion.TLSv1_2, timeout=timeout_s)
            if base["ok"]:
                cert_info = parse_certificate_info(base["der"])
                days_left = cert_info.get("days_left")
                not_after = cert_info.get("not_after") or "未知"
                issuer = cert_info.get("issuer_cn") or cert_info.get("issuer_o") or "未知颁发者"
                subject = cert_info.get("subject_cn") or "未知主体"

                if days_left is not None and days_left < 0:
                    emit(_mk(
                        host, port, f"SSL/TLS 证书已过期（过期于 {not_after}）",
                        "medium", "tls:expired-cert",
                        f"协商版本 {base['version']}，证书使用者 CN={subject}，颁发者={issuer}，有效期至 {not_after}（已过期 {abs(days_left)} 天）",
                        "立即更换由受信任 CA 签发的有效证书并部署自动续期任务（如 acme.sh / certbot / Windows ACME 客户端）。",
                        service=svc or "https",
                    ))
                elif days_left is not None and days_left <= 14:
                    emit(_mk(
                        host, port, f"SSL/TLS 证书即将到期（剩余 {days_left} 天）",
                        "low", "tls:expiring-cert",
                        f"证书使用者 CN={subject}，有效期至 {not_after}（剩余 {days_left} 天）",
                        "证书到期前完成续签并 reload 服务配置，检查证书自动续签定时任务运行状态。",
                        confidence="确认",
                        service=svc or "https",
                    ))
                else:
                    _ok_v, reason_v, _ = verify_certificate_strict(host, port, server_hostname=hostname or None, timeout=timeout_s)
                    low_r = reason_v.lower()
                    if not _ok_v:
                        if "mismatch" in low_r:
                            emit(_mk(
                                host, port, "SSL/TLS 证书域名与访问目标不匹配",
                                "low", "tls:cert-name-mismatch",
                                f"系统证书链校验提示：{reason_v}（证书 CN={subject}，颁发者={issuer}）",
                                "为服务实际使用的域名申请正确 SAN 证书，并通过域名而非裸 IP 访问 HTTPS 服务；内网私有 CA 可将根证书分发到客户端信任库。",
                                description="证书主题备用名称(SAN)不包含当前访问的 IP/域名。内网用 IP 访问带域名证书的服务较常见，浏览器同样会告警。",
                                service=svc or "https",
                            ))
                        elif "self" in low_r or "issuer" in low_r or "unable to get local" in low_r or "chain" in low_r or "自签" in low_r:
                            emit(_mk(
                                host, port, "SSL/TLS 使用自签名或不受系统信任的证书",
                                "low" if not is_public else "medium", "tls:self-signed-cert",
                                f"系统信任链校验未通过：{reason_v}\n证书使用者 CN={subject}，颁发者={issuer}（有效期至 {not_after}）",
                                "公网服务请使用受信任公共 CA 证书；内部服务建议搭建内部 CA 并将根证书推送到受管终端信任库，避免用户习惯忽略证书告警。",
                                description="自签名或私有 CA 证书默认不受操作系统信任，存在中间人替换证书而不被用户察觉的风险（内网自签属常见现象，评级从低）。",
                                service=svc or "https",
                            ))

            # 已弃用 TLS 1.0 / 1.1 实测握手（以真正握手成功为准，不靠猜）
            legacy_ok: list[str] = []
            for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
                if cancel_event is not None and cancel_event.is_set():
                    break
                r = probe_tls_handshake(host, port, min_version=ver, max_version=ver, ciphers="ALL:@SECLEVEL=0", timeout=min(timeout_s, 2.0))
                if r["ok"]:
                    legacy_ok.append(f"{label}（套件 {r['cipher']}）")
            if legacy_ok:
                emit(_mk(
                    host, port, "支持已弃用的旧版 TLS 协议（TLS 1.0 / TLS 1.1）",
                    "medium", "tls:deprecated-protocol",
                    f"实际 TLS 握手成功返回：{'；'.join(legacy_ok)}。现代协议基线实测可用：{base['version'] or '未确认'}",
                    "在服务器 SSL/TLS 配置中禁用 TLSv1 和 TLSv1_1，最低仅允许 TLSv1.2（优先 TLSv1.3）并启用现代 ECDHE-AEAD 密码套件。",
                    description="TLS 1.0 与 TLS 1.1 已被 IETF（RFC 8996）正式废弃，存在 BEAST/POODLE 降级与弱哈希算法风险。本结论通过真实握手验证。",
                    service=svc or "https",
                ))

            weak_c = probe_tls_handshake(
                host, port, max_version=ssl.TLSVersion.TLSv1_2,
                ciphers="DES-CBC3-SHA:ECDHE-RSA-DES-CBC3-SHA:RC4-SHA:RC4-MD5:@SECLEVEL=0",
                timeout=min(timeout_s, 2.0),
            )
            if weak_c["ok"] and any(k in weak_c["cipher"].upper() for k in ("3DES", "DES", "RC4")):
                emit(_mk(
                    host, port, "支持弱加密套件（DES / 3DES / RC4）",
                    "medium", "tls:weak-cipher",
                    f"弱套件限制握手成功，协商到套件：{weak_c['cipher']}（协议 {weak_c['version']}）",
                    "在服务端禁用 3DES/DES/RC4 加密套件，仅保留 AES-GCM 或 ChaCha20-Poly1305 套件。",
                    service=svc or "https",
                ))

        # ---- 3. HTTP 安全基线审计（原始 Socket 直连，绕过系统代理） ----
        is_http_candidate = ("http" in svc and not svc.startswith("https")) or port in COMMON_HTTP_PORTS
        if is_http_candidate and (svc not in NON_HTTP_SERVICES):
            use_tls = (port in tls_done or "https" in svc or port in (443, 8443, 9443))
            resp = http_request_raw(host, port, "GET", "/", use_ssl=use_tls, timeout=timeout_s, max_bytes=32768)
            if not resp.ok and use_tls:
                use_tls = False
                resp = http_request_raw(host, port, "GET", "/", use_ssl=False, timeout=timeout_s, max_bytes=32768)

            if resp.ok and resp.status_code > 0:
                http_done.add(port)
                text = resp.body.decode("utf-8", errors="ignore")
                tm = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
                title = re.sub(r"\s+", " ", tm.group(1)).strip()[:80] if tm else ""
                srv_hdr = resp.header("server", "")
                summary_banner = f"{resp.status_line}"
                if srv_hdr:
                    summary_banner += f" | Server: {srv_hdr}"
                if title:
                    summary_banner += f" | Title: {title}"
                ep = PortInfo(
                    port=port, protocol="tcp", state="open",
                    service="https" if use_tls else "http",
                    extra_info=srv_hdr[:100], banner=summary_banner[:220], source="baseline",
                )
                result.enriched_ports.append(ep)

                missing: list[str] = []
                if "content-security-policy" not in resp.headers:
                    missing.append("Content-Security-Policy（限制脚本来源，缓解 XSS）")
                if "x-content-type-options" not in resp.headers:
                    missing.append("X-Content-Type-Options: nosniff（防止 MIME 嗅探）")
                if "x-frame-options" not in resp.headers and "frame-ancestors" not in resp.header("content-security-policy"):
                    missing.append("X-Frame-Options / CSP frame-ancestors（防点击劫持）")
                if "referrer-policy" not in resp.headers:
                    missing.append("Referrer-Policy（控制跨站 Referer 泄漏）")
                if use_tls and "strict-transport-security" not in resp.headers:
                    missing.append("Strict-Transport-Security（强制 HTTPS，防 SSL 剥离）")

                cookie_notes: list[str] = []
                for c in resp.header_all("set-cookie")[:4]:
                    parts = c.split(";")
                    cname = parts[0].split("=", 1)[0].strip()[:40] or "(cookie)"
                    flags = c.lower()
                    lacks: list[str] = []
                    if "httponly" not in flags:
                        lacks.append("HttpOnly")
                    if use_tls and "secure" not in flags:
                        lacks.append("Secure")
                    if "samesite" not in flags:
                        lacks.append("SameSite")
                    if lacks:
                        cookie_notes.append(f"Cookie [{cname}] 缺少属性 {', '.join(lacks)}")

                if missing or cookie_notes:
                    ev_lines = [f"请求：{'HTTPS' if use_tls else 'HTTP'}://{host}:{port}/ -> {resp.status_line}"]
                    if srv_hdr:
                        ev_lines.append(f"Server 响应头：{srv_hdr}")
                    if missing:
                        ev_lines.append("未设置的安全响应头：\n  - " + "\n  - ".join(missing))
                    if cookie_notes:
                        ev_lines.append("Cookie 属性提醒：\n  - " + "\n  - ".join(cookie_notes))
                    emit(_mk(
                        host, port, "HTTP 安全响应头 / Cookie 属性加固建议",
                        "low", "http:security-headers",
                        "\n".join(ev_lines),
                        "在 Web 服务器或反向代理（Nginx/Apache/Caddy/IIS）统一添加：X-Content-Type-Options: nosniff、X-Frame-Options: SAMEORIGIN、Referrer-Policy: strict-origin-when-cross-origin；按需配置 CSP；HTTPS 站点开启 HSTS；会话 Cookie 设置 HttpOnly; Secure; SameSite。",
                        description="安全响应头属于浏览器纵深防御加固项，缺失本身不代表存在可直接利用的漏洞，因此在内部网络统一归为低危提示，建议与业务兼容性核对后配置。",
                        confidence="确认（直接读取响应头）",
                        service="https" if use_tls else "http",
                    ))

                # TRACE 回显标记验证（只有服务端真的回显随机标记才报告）
                marker = f"ns-{int(time.time() * 1000) % 100000000:x}"
                tr = http_request_raw(
                    host, port, "TRACE", "/", use_ssl=use_tls, timeout=min(timeout_s, 2.5), max_bytes=16384,
                    extra_headers={"X-NetScope-Marker": marker},
                )
                if tr.ok and tr.status_code == 200 and marker.encode() in tr.body:
                    emit(_mk(
                        host, port, "HTTP TRACE 方法启用（已验证头部回显）",
                        "low", "http:trace-method",
                        f"发送 TRACE / 携带随机标记 X-NetScope-Marker: {marker}，服务器返回 HTTP 200 并在响应体中原样回显该标记：\n{tr.body[:240].decode('utf-8', errors='replace')}",
                        "在 Web 服务器配置中禁用 TRACE/TRACK 方法（如 Apache 设置 TraceEnable Off，Nginx 通过 limit_except GET POST HEAD 限制或返回 405）。",
                        description="TRACE 方法会原样回显客户端请求头（含 Cookie 等敏感头），若与 XSS 结合可能被用于跨站跟踪（XST）。本结论已通过回显验证排除误报。",
                        confidence="确认（回显验证）",
                        service="https" if use_tls else "http",
                    ))

    return result


def ipaddress_ip(value: str):
    import ipaddress

    return ipaddress.ip_address(value)
