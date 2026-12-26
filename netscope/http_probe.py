"""内网直连 HTTP / TLS 探测与 X.509 证书解析模块。

为什么不用 requests / urllib：
    用户机器可能开着系统 HTTP 代理（例如本机 xray 监听 127.0.0.1:10864），Python 标准库默认读取
    WinINET / 环境变量代理设置，会把发往内网 IP 的 HTTP 请求交给代理进程转发，造成假响应或假开放。
    因此本模块一律使用原始 socket.create_connection / socket.socket 直接连接目标 IP，并裸封装 SSL。

安全边界：
    仅发送标准读取请求（GET/HEAD/TRACE 探测），不携带凭据、不做写入；所有响应读取均设 max_bytes 上限防内存撑爆。
"""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import struct
from dataclasses import dataclass, field
from urllib.parse import urlparse


@dataclass
class RawHttpResponse:
    ok: bool = False
    status_code: int = 0
    status_line: str = ""
    headers: dict[str, str] = field(default_factory=dict)  # lower-case -> 合并值
    header_items: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    is_tls: bool = False
    tls_version: str = ""
    tls_cipher: str = ""
    peer_cert_der: bytes = b""
    error: str = ""

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def header_all(self, name: str) -> list[str]:
        low = name.lower()
        return [v for k, v in self.header_items if k == low]


def _read_http_chunked(raw: bytes, max_body: int) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(raw) and len(out) < max_body:
        nl = raw.find(b"\r\n", pos)
        if nl < 0:
            break
        line = raw[pos:nl].split(b";", 1)[0].strip()
        try:
            size = int(line, 16)
        except ValueError:
            break
        if size == 0:
            break
        pos = nl + 2
        out.extend(raw[pos : pos + size])
        pos += size + 2
    return bytes(out[:max_body])


def http_request_raw(
    host: str,
    port: int,
    method: str = "GET",
    path: str = "/",
    use_ssl: bool = False,
    timeout: float = 2.5,
    extra_headers: dict[str, str] | None = None,
    body: bytes = b"",
    max_bytes: int = 65536,
) -> RawHttpResponse:
    """向指定主机端口发送一次原始 HTTP/HTTPS 请求（绕过系统代理），解析状态行、响应头与有限长度响应体。

    支持 Content-Length 与 Transfer-Encoding: chunked 解码；不自动跟随重定向（返回原始 30x 状态供上层判断）。
    """

    res = RawHttpResponse(is_tls=use_ssl)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    active: socket.socket | ssl.SSLSocket = sock
    try:
        sock.settimeout(timeout)
        rc = sock.connect_ex((host, port))
        if rc != 0:
            res.error = f"TCP 连接失败 (错误码 {rc})"
            return res
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                active = ctx.wrap_socket(sock, server_hostname=host)
            except (ssl.SSLError, OSError) as exc:
                res.error = f"TLS 握手失败：{exc}"
                return res
            res.tls_version = active.version() or ""
            ciph = active.cipher()
            res.tls_cipher = ciph[0] if ciph else ""
            try:
                res.peer_cert_der = active.getpeercert(binary_form=True) or b""
            except Exception:
                pass
        active.settimeout(timeout)
        host_hdr = host if port in (80, 443) else f"{host}:{port}"
        if ":" in host and not host.startswith("["):
            host_hdr = f"[{host}]:{port}" if port not in (80, 443) else f"[{host}]"
        hdrs = {
            "Host": host_hdr,
            "User-Agent": "NetScope-DeviceAudit/1.1",
            "Accept": "*/*",
            "Connection": "close",
        }
        if extra_headers:
            hdrs.update(extra_headers)
        if body:
            hdrs["Content-Length"] = str(len(body))
        req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
        active.sendall(req.encode("utf-8") + (body or b""))

        raw = bytearray()
        deadline = __import__("time").monotonic() + timeout
        while len(raw) < max_bytes * 2:
            if __import__("time").monotonic() > deadline:
                break
            try:
                block = active.recv(min(16384, max_bytes * 2 - len(raw)))
            except socket.timeout:
                break
            except OSError:
                break
            if not block:
                break
            raw.extend(block)
            # 简单判断非分块正文是否已收齐
            if b"\r\n\r\n" in raw:
                hpart, bpart = bytes(raw).split(b"\r\n\r\n", 1)
                low_h = hpart.lower()
                if b"transfer-encoding: chunked" not in low_h:
                    cl = None
                    for line in hpart.split(b"\r\n")[1:]:
                        if line.lower().startswith(b"content-length:"):
                            try:
                                cl = int(line.split(b":", 1)[1].strip())
                            except ValueError:
                                pass
                    if cl is not None and len(bpart) >= cl:
                        break
                    if method.upper() == "HEAD":
                        break
        if not raw:
            res.error = "未收到 HTTP 响应字节"
            return res
        header_end = raw.find(b"\r\n\r\n")
        hblock = bytes(raw[:header_end]) if header_end >= 0 else bytes(raw)
        rbody = bytes(raw[header_end + 4 :]) if header_end >= 0 else b""
        lines = hblock.decode("iso-8859-1", errors="replace").split("\r\n")
        first = lines[0] if lines else ""
        if first.startswith("HTTP/"):
            parts = first.split(None, 2)
            try:
                res.status_code = int(parts[1]) if len(parts) > 1 else 0
            except ValueError:
                res.status_code = 0
            res.status_line = first[:160]
            res.ok = True
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                k = k.strip().lower()
                v = v.strip()
                res.header_items.append((k, v))
                if k in res.headers:
                    res.headers[k] = res.headers[k] + ", " + v
                else:
                    res.headers[k] = v
        if "chunked" in res.header("transfer-encoding").lower():
            res.body = _read_http_chunked(rbody, max_bytes)
        else:
            res.body = rbody[:max_bytes]
        return res
    except OSError as exc:
        res.error = f"{type(exc).__name__}: {exc}"
        return res
    finally:
        try:
            active.close()
        except OSError:
            pass


def fetch_lan_url_text(url: str, timeout: float = 2.0, max_bytes: int = 262144) -> tuple[str, str]:
    """以内网直连方式抓取 UPnP 设备描述 XML / 文本（不经系统代理，返回 (文本, 错误信息)）。"""
    p = urlparse(url)
    if p.scheme.lower() not in ("http", "") or not p.hostname:
        return "", "仅支持内网 http:// UPnP 描述地址"
    host = p.hostname
    port = p.port or 80
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    resp = http_request_raw(host, port, "GET", path, use_ssl=False, timeout=timeout, max_bytes=max_bytes)
    if not resp.ok:
        return "", resp.error or "请求失败"
    return resp.body.decode("utf-8", errors="replace"), ""


# ---------- 极简 ASN.1 DER 证书有效期与 CN/O 解析 ----------

def _der_tlv(data: bytes, pos: int) -> tuple[int, int, int, int]:
    if pos >= len(data):
        raise ValueError("TLV 越界")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("长度字节越界")
    lb = data[pos]
    pos += 1
    if lb & 0x80:
        n = lb & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise ValueError("非法长长度")
        length = int.from_bytes(data[pos : pos + n], "big")
        pos += n
    else:
        length = lb
    end = pos + length
    if end > len(data):
        raise ValueError("内容长度超出证书长度")
    return tag, pos, end, end


def _parse_asn1_time(raw: bytes, tag: int) -> dt.datetime | None:
    s = raw.decode("ascii", errors="ignore").strip()
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            s = s.split(".")[0].rstrip("Z")
            yy = int(s[:2])
            year = 1900 + yy if yy >= 50 else 2000 + yy
            rest = s[2:].ljust(10, "0")
            dt_obj = dt.datetime.strptime(f"{year:04d}{rest[:10]}", "%Y%m%d%H%M%S")
        else:  # GeneralizedTime YYYYMMDDHHMMSSZ
            s = s.split(".")[0].rstrip("Z")
            dt_obj = dt.datetime.strptime(s[:14].ljust(14, "0"), "%Y%m%d%H%M%S")
        return dt_obj.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def _parse_name_cn_org(seq_data: bytes) -> tuple[str, str]:
    cn, org = "", ""
    pos = 0
    try:
        while pos < len(seq_data):
            tag, s, e, pos = _der_tlv(seq_data, pos)
            if tag != 0x31:  # SET
                continue
            p2 = s
            while p2 < e:
                t2, s2, e2, p2 = _der_tlv(seq_data, p2)  # SEQUENCE (AttributeTypeAndValue)
                p3 = s2
                oid_bytes = b""
                val = ""
                while p3 < e2:
                    t3, s3, e3, p3 = _der_tlv(seq_data, p3)
                    if t3 == 0x06:
                        oid_bytes = seq_data[s3:e3]
                    else:
                        val = seq_data[s3:e3].decode("utf-8", errors="ignore").strip()
                if oid_bytes == bytes([0x55, 0x04, 0x03]) and val:  # 2.5.4.3 commonName
                    cn = val
                elif oid_bytes == bytes([0x55, 0x04, 0x0A]) and val:  # 2.5.4.10 organizationName
                    org = val
    except Exception:
        pass
    return cn, org


def parse_certificate_info(der: bytes) -> dict:
    """解析 DER 编码 X.509 证书的有效期（UTCTime/GeneralizedTime）、Subject/Issuer CN 与剩余天数。

    纯 Python ASN.1 TLV 解析，不依赖 OpenSSL 命令行或第三方库；解析失败字段保持 None/空串而不抛异常。
    """
    info: dict = {"not_before": None, "not_after": None, "subject_cn": "", "subject_o": "", "issuer_cn": "", "issuer_o": "", "days_left": None}
    if not der:
        return info
    try:
        tag, s, e, _ = _der_tlv(der, 0)
        if tag != 0x30:
            return info
        tag, s, e, _ = _der_tlv(der, s)  # tbsCertificate
        pos = s
        # 跳过可选 [0] version
        if pos < e and der[pos] == 0xA0:
            _, _, _, pos = _der_tlv(der, pos)
        # serialNumber, signatureAlgorithm, issuer, validity, subject
        for _ in range(2):
            _, _, _, pos = _der_tlv(der, pos)
        # issuer
        _, s_i, e_i, pos = _der_tlv(der, pos)
        info["issuer_cn"], info["issuer_o"] = _parse_name_cn_org(der[s_i:e_i])
        # validity SEQUENCE
        _, s_v, e_v, pos = _der_tlv(der, pos)
        t1, s1, e1, p_next = _der_tlv(der, s_v)
        t2, s2, e2, _ = _der_tlv(der, p_next)
        nb = _parse_asn1_time(der[s1:e1], t1)
        na = _parse_asn1_time(der[s2:e2], t2)
        info["not_before"] = nb.strftime("%Y-%m-%d") if nb else ""
        info["not_after"] = na.strftime("%Y-%m-%d") if na else ""
        if na:
            info["days_left"] = (na - dt.datetime.now(dt.timezone.utc)).days
        # subject
        _, s_sub, e_sub, _ = _der_tlv(der, pos)
        info["subject_cn"], info["subject_o"] = _parse_name_cn_org(der[s_sub:e_sub])
    except Exception:
        pass
    return info


def probe_tls_handshake(
    host: str,
    port: int,
    min_version: ssl.TLSVersion | None = None,
    max_version: ssl.TLSVersion | None = None,
    ciphers: str | None = None,
    timeout: float = 2.2,
    verify: bool = False,
    server_hostname: str | None = None,
) -> dict:
    """按指定协议版本/套件范围尝试真实 TLS 握手，返回协商出的版本、套件、证书 DER 与错误原因（用于旧协议实测）。"""
    out = {"ok": False, "version": "", "cipher": "", "der": b"", "error": "", "verify_error": ""}
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    raw = socket.socket(family, socket.SOCK_STREAM)
    ssock = None
    try:
        raw.settimeout(timeout)
        if raw.connect_ex((host, port)) != 0:
            out["error"] = "TCP 不可达"
            return out
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if min_version is not None:
            ctx.minimum_version = min_version
        if max_version is not None:
            ctx.maximum_version = max_version
        if ciphers:
            try:
                ctx.set_ciphers(ciphers)
            except ssl.SSLError:
                pass
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sni = server_hostname if server_hostname else (None if host[0].isdigit() or ":" in host else host)
        try:
            ssock = ctx.wrap_socket(raw, server_hostname=sni)
        except ssl.SSLCertVerificationError as exc:
            out["verify_error"] = str(exc)
            return out
        except ssl.SSLError as exc:
            out["error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
            return out
        out["ok"] = True
        out["version"] = ssock.version() or ""
        ciph = ssock.cipher()
        out["cipher"] = ciph[0] if ciph else ""
        try:
            out["der"] = ssock.getpeercert(binary_form=True) or b""
        except Exception:
            pass
        return out
    except OSError as exc:
        out["error"] = str(exc)[:120]
        return out
    finally:
        for s in (ssock, raw):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def verify_certificate_strict(host: str, port: int, server_hostname: str | None = None, timeout: float = 2.2) -> tuple[bool, str, bytes]:
    """使用操作系统信任链与主机名规则严格校验证书，返回 (是否可信, 原因说明, 证书DER)（用于区分自签/过期/域名不符）。"""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    raw = socket.socket(family, socket.SOCK_STREAM)
    ssock = None
    try:
        raw.settimeout(timeout)
        if raw.connect_ex((host, port)) != 0:
            return False, "TCP 不可达", b""
        ctx = ssl.create_default_context()
        sni = server_hostname or host
        ssock = ctx.wrap_socket(raw, server_hostname=sni)
        der = b""
        try:
            der = ssock.getpeercert(binary_form=True) or b""
        except Exception:
            pass
        return True, "证书链与域名验证通过", der
    except ssl.SSLCertVerificationError as exc:
        reason = getattr(exc, "verify_message", "") or str(exc)
        return False, f"{reason}", b""
    except (ssl.SSLError, OSError) as exc:
        return False, f"握手异常：{str(exc)[:120]}", b""
    finally:
        for s in (ssock, raw):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
