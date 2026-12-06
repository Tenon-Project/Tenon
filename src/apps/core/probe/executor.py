"""中性的对外探测执行器。

宿主里所有需要真实网络套接字的连通性探测（HTTP 状态、TCP 端口、ICMP、DNS
记录、TLS 证书）都走这里，避免每个调用方各写一套 SSRF 绕过检查。

与 ``apps.core.validation.network_rules`` 的分工：

- ``network_rules`` 负责「这个目标能不能连」，并给出 DNS 固定后的地址；
- 本模块负责「怎么连、连完怎么判定」，并在每次建连前重新校验。

``allow_private_network=True`` 只放行内网服务（10/172.16/192.168 等私网段），
回环、链路本地、云元数据与保留地址始终拒绝——后者不承载任何被允许的业务，
却能读到 Panel 自身服务或实例凭据。

任何探测都不会把原始请求头、DNS 应答全集或证书原始字节返回给调用方。
"""

from __future__ import annotations

import ipaddress
import platform
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

from src.apps.core.validation.network_rules import (
    METADATA_IPS,
    PRIVATE_HOSTNAMES,
    SSRFBlockedError,
    ResolvedOutboundUrl,
    pinned_requests_session,
)
from src.apps.plugin.ports.probe import (
    MAX_PROBE_BODY_PREVIEW_CHARS,
    MAX_PROBE_REDIRECTS,
    ProbeCertificate,
    ProbeOptions,
    ProbeResult,
    ProbeTarget,
)


#: 默认 User-Agent：与绝大多数监控产品一致，避免被 WAF 当作脚本流量拒绝。
DEFAULT_PROBE_USER_AGENT = (
    "Mozilla/5.0 (compatible; TenonProbe/1.0; +https://tenon.local)"
)

#: 探测响应体超过该字节数时只保留前缀，不把整个响应读进内存。
MAX_PROBE_RESPONSE_BYTES = 1024 * 1024

#: 跨源重定向必须丢弃的凭据类请求头。
_SENSITIVE_PROBE_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
})

_HTTP_STATUS_LABELS = {
    301: "永久重定向",
    302: "临时重定向",
    401: "未授权",
    403: "禁止访问",
    404: "资源不存在",
    429: "请求过于频繁",
    500: "服务器内部错误",
    502: "网关错误",
    503: "服务不可用",
    504: "网关超时",
}


def _status_label(status_code: int) -> str:
    """把常见状态码翻成监控场景可读的中文标签。"""
    if status_code in _HTTP_STATUS_LABELS:
        return f"{_HTTP_STATUS_LABELS[status_code]} ({status_code})"
    prefix = str(status_code)[:1]
    category = {
        "1": "信息响应",
        "2": "成功",
        "3": "重定向",
        "4": "客户端错误",
        "5": "服务器错误",
    }.get(prefix, "未知状态")
    return f"{category} ({status_code})"


def _elapsed_ms(started_at: float) -> float:
    """返回自 ``started_at`` 起经过的毫秒数，保留两位小数。"""
    return round((time.monotonic() - started_at) * 1000, 2)


def _blocked_result(target: ProbeTarget, message: str) -> ProbeResult:
    """构造被安全策略拦截的探测结论。"""
    return ProbeResult(
        ok=False,
        kind=target.kind,
        error_kind="target_blocked",
        error_message=message[:500],
    )


def _failed_result(
    target: ProbeTarget,
    error_kind: str,
    message: str,
    *,
    latency_ms: float = 0.0,
    status_code: int | None = None,
) -> ProbeResult:
    """构造通用失败结论。"""
    return ProbeResult(
        ok=False,
        kind=target.kind,
        latency_ms=latency_ms,
        status_code=status_code,
        error_kind=error_kind,
        error_message=str(message)[:500],
    )


def _embedded_probe_ipv4(ip: ipaddress._BaseAddress) -> ipaddress.IPv4Address | None:
    """解出 IPv6 地址内嵌的 IPv4 目标；非内嵌形式返回 None。

    ``::ffff:127.0.0.1``（IPv4-mapped）、``2002:7f00:1::``（6to4）与 Teredo
    编码的真实连接目标都是内嵌 IPv4；不做解包时，这些形态的标志位反映的是
    IPv6 外层，私网判定会漏掉藏在里面的回环与元数据地址。
    """
    if not isinstance(ip, ipaddress.IPv6Address):
        return None
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip in _SIX_TO_FOUR_NETWORK:
        # 6to4 把 IPv4 放在前缀 2002::/16 之后的 32 位（bit 112..81），
        # 整体右移 80 位再取低 32 位才是被内嵌的 IPv4 目标。
        return ipaddress.IPv4Address(int(ip) >> 80 & 0xFFFFFFFF)
    if ip in _TEREDO_NETWORK:
        return ipaddress.IPv4Address((~int(ip)) & 0xFFFFFFFF)
    return None


#: 6to4 隧道段（2002::/16）：低 32 位承载被内嵌的 IPv4 目标。
_SIX_TO_FOUR_NETWORK = ipaddress.ip_network("2002::/16")

#: Teredo 隧道段（2001::/32）：对 32 位取反得到被内嵌的 IPv4 目标。
_TEREDO_NETWORK = ipaddress.ip_network("2001::/32")


def _is_forbidden_probe_ip(ip: ipaddress._BaseAddress, *, allow_private_network: bool) -> bool:
    """判断解析结果能否作为探测目标。

    即使允许内网，回环、链路本地、云元数据与保留地址也必须拒绝：这些地址
    不承载被允许的业务，却能让调用方读走宿主自身服务或实例凭据。判定基于
    解包后的真实 IPv4 目标，不依赖标准库版本对 mapped 地址的标志位行为。
    """
    embedded = _embedded_probe_ipv4(ip)
    if embedded is not None:
        return _is_forbidden_probe_ip(embedded, allow_private_network=allow_private_network)
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
        or str(ip) in METADATA_IPS
    ):
        return True
    if ip.is_private:
        return not allow_private_network
    return False


def _resolve_probe_address(
    host: str,
    port: int | None,
    *,
    allow_private_network: bool,
) -> str:
    """解析探测目标并固定一个可用地址。

    :raises SSRFBlockedError: 目标为空、是本地主机名，或解析到禁用地址。
    """
    normalized = (host or "").strip().lower().rstrip(".")
    if not normalized:
        raise SSRFBlockedError("探测目标主机为空")
    if normalized in PRIVATE_HOSTNAMES or normalized.endswith(".localhost"):
        raise SSRFBlockedError(f"禁止探测本地主机: {normalized}")
    if port is not None and not 1 <= int(port) <= 65535:
        raise SSRFBlockedError(f"探测端口超出范围: {port}")
    try:
        literal = ipaddress.ip_address(normalized)
    except ValueError:
        literal = None
    if literal is not None:
        if _is_forbidden_probe_ip(literal, allow_private_network=allow_private_network):
            raise SSRFBlockedError(f"禁止探测内网或保留 IP: {normalized}")
        return str(literal)
    if len(normalized) > 253:
        raise SSRFBlockedError(f"探测目标主机名过长: {normalized}")
    try:
        answers = socket.getaddrinfo(normalized, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"探测目标 DNS 解析失败: {normalized}") from exc
    addresses: list[str] = []
    for item in answers:
        address = str(ipaddress.ip_address(item[4][0]))
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise SSRFBlockedError(f"探测目标解析结果为空: {normalized}")
    # 混合 A/AAAA 记录里只要有一个禁用地址就整体拒绝：否则同一域名在
    # 不同客户端上会落到不同网段，形成可绕过的策略分歧。
    for address in addresses:
        if _is_forbidden_probe_ip(
            ipaddress.ip_address(address),
            allow_private_network=allow_private_network,
        ):
            raise SSRFBlockedError(f"探测目标解析到禁用 IP: {normalized} -> {address}")
    return addresses[0]


def _probe_http_url(target: ProbeTarget) -> str:
    """由目标拼出完整 URL，``path`` 缺省为根路径。"""
    host = target.host.strip()
    default_port = 443 if target.scheme == "https" else 80
    port_suffix = ""
    if target.port is not None and target.port != default_port:
        port_suffix = f":{target.port}"
    path = target.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return f"{target.scheme}://{host}{port_suffix}{path}"


def _probe_user_agent() -> str:
    """探测默认 User-Agent。"""
    return DEFAULT_PROBE_USER_AGENT


class _PinnedProbeSession:
    """把连接固定到已校验地址、但保留原 Host/SNI 的请求会话。

    内网探测无法使用 ``pinned_requests_session``（它只接受公网目标），因此
    这里复用同一思路：重写连接目标而不是关闭证书校验。
    """

    def __init__(self, *, address: str, host: str, port: int):
        self._address = address
        self._host = host
        self._port = port

    def __enter__(self):
        import requests
        from requests.adapters import HTTPAdapter
        from urllib3 import PoolManager
        from urllib3.connection import HTTPConnection, HTTPSConnection
        from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

        address = self._address

        class _PinnedConnection(HTTPConnection):
            def _new_conn(self):
                self._dns_host = address
                return super()._new_conn()

        class _PinnedHttpsConnection(HTTPSConnection):
            def _new_conn(self):
                self._dns_host = address
                return super()._new_conn()

        class _PinnedPool(HTTPConnectionPool):
            ConnectionCls = _PinnedConnection

        class _PinnedHttpsPool(HTTPSConnectionPool):
            ConnectionCls = _PinnedHttpsConnection

        class _PinnedAdapter(HTTPAdapter):
            def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
                # ``pool_classes_by_scheme`` 只能在 PoolManager 构造后替换：
                # 作为关键字参数透传会进入 urllib3 的 pool key 归一化，
                # 触发 ``PoolKey.__new__() unexpected keyword argument``。
                self.poolmanager = PoolManager(
                    num_pools=connections,
                    maxsize=maxsize,
                    block=block,
                    **pool_kwargs,
                )
                self.poolmanager.pool_classes_by_scheme = {
                    "http": _PinnedPool,
                    "https": _PinnedHttpsPool,
                }

        session = requests.Session()
        session.trust_env = False
        session.mount("http://", _PinnedAdapter())
        session.mount("https://", _PinnedAdapter())
        self._session = session
        return session

    def __exit__(self, exc_type, exc, tb):
        self._session.close()
        return False


def _resolved_url_target(
    url: str,
    *,
    allow_private_network: bool,
) -> tuple[str, str, int]:
    """解析 HTTP URL，返回 (固定地址, 主机名, 端口)。"""
    parsed = urlparse(str(url or ""))
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"探测 URL 只允许 HTTP/HTTPS: {scheme}")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("探测 URL 不允许包含凭据")
    host = (parsed.hostname or "").lower()
    if not host:
        raise SSRFBlockedError("探测 URL 缺少 host")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError("探测 URL 端口无效") from exc
    address = _resolve_probe_address(host, port, allow_private_network=allow_private_network)
    return address, host, port


def _request_headers(options: ProbeOptions) -> dict[str, str]:
    """组装探测请求头；``Host`` 等逐跳头不允许被插件覆盖。"""
    headers = {"User-Agent": DEFAULT_PROBE_USER_AGENT}
    for name, value in options.custom_headers:
        key = name.strip()
        if not key or key.lower() in {"host", "connection", "content-length", "transfer-encoding"}:
            continue
        headers[key] = value
    return headers


def _status_matches(options: ProbeOptions, status_code: int) -> bool:
    """判断状态码是否符合预期；未声明预期时接受任意 2xx。"""
    if not options.expected_status:
        return 200 <= status_code < 300
    return status_code in options.expected_status


def _keyword_matches(options: ProbeOptions, body: str) -> bool:
    """判断关键词规则；``keyword_invert`` 表示关键词出现即判故障。"""
    if not options.keyword:
        return True
    found = options.keyword in body
    return not found if options.keyword_invert else found


def _read_certificate(der_cert: bytes) -> ProbeCertificate | None:
    """把 DER 证书解析成不含原始字节的摘要。"""
    from cryptography import x509

    try:
        node = x509.load_der_x509_certificate(der_cert)
    except ValueError:
        return None
    not_after = getattr(node, "not_valid_after_utc", None)
    not_before = getattr(node, "not_valid_before_utc", None)
    days_remaining = None
    if not_after is not None:
        days_remaining = (not_after - datetime.now(timezone.utc)).days
    return ProbeCertificate(
        subject=node.subject.rfc4514_string()[:512],
        issuer=node.issuer.rfc4514_string()[:512],
        not_before_epoch=int(not_before.timestamp()) if not_before is not None else None,
        not_after_epoch=int(not_after.timestamp()) if not_after is not None else None,
        days_remaining=days_remaining,
        serial_number=format(node.serial_number, "x")[:128],
    )


def _collect_certificate(
    hostname: str,
    port: int,
    address: str,
    *,
    verify_tls: bool,
    timeout_seconds: float,
) -> ProbeCertificate | None:
    """以已解析地址建连并读取对端证书。

    别名/SNI 仍使用原始主机名，TCP 只连到已校验的地址，避免二次解析。
    """
    context = ssl.create_default_context()
    if not verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((address, port), timeout=timeout_seconds) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as tls_socket:
                der_cert = tls_socket.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None
    if not der_cert:
        return None
    return _read_certificate(der_cert)


def _probe_http(
    target: ProbeTarget,
    options: ProbeOptions,
    *,
    allow_private_network: bool,
) -> ProbeResult:
    """执行一次 HTTP(S) 探测，含手动重定向与逐跳 SSRF 复核。"""
    import requests

    url = _probe_http_url(target)
    headers = _request_headers(options)
    redirect_limit = MAX_PROBE_REDIRECTS if options.follow_redirects else 0
    started_at = time.monotonic()
    current_url = url
    redirects = 0

    while True:
        try:
            address, hostname, port = _resolved_url_target(
                current_url,
                allow_private_network=allow_private_network,
            )
        except SSRFBlockedError as exc:
            return _blocked_result(target, f"探测目标不安全: {exc}")

        try:
            with _PinnedProbeSession(address=address, host=hostname, port=port) as session:
                response = session.get(
                    current_url,
                    headers=headers,
                    timeout=options.timeout_seconds,
                    allow_redirects=False,
                    verify=options.verify_tls,
                    stream=True,
                )
                try:
                    location = response.headers.get("Location")
                    if (
                        300 <= response.status_code < 400
                        and location
                        and redirects < redirect_limit
                    ):
                        current_url = urljoin(current_url, location)
                        redirects += 1
                        continue

                    latency_ms = _elapsed_ms(started_at)
                    body_preview = _read_body_preview(response)
                    status_code = int(response.status_code)
                finally:
                    response.close()
        except requests.exceptions.Timeout:
            return _failed_result(
                target, "timeout", "请求超时",
                latency_ms=_elapsed_ms(started_at),
            )
        except requests.exceptions.SSLError as exc:
            return _failed_result(
                target, "tls_failure", f"TLS 握手失败: {exc}",
                latency_ms=_elapsed_ms(started_at),
            )
        except requests.exceptions.ConnectionError as exc:
            return _failed_result(
                target, "connect_failure", f"连接失败: {exc}",
                latency_ms=_elapsed_ms(started_at),
            )
        except requests.exceptions.RequestException as exc:
            return _failed_result(
                target, "connect_failure", f"请求异常: {exc}",
                latency_ms=_elapsed_ms(started_at),
            )
        break

    certificate = None
    if urlparse(current_url).scheme == "https":
        parsed = urlparse(current_url)
        try:
            cert_address, cert_host, cert_port = _resolved_url_target(
                current_url,
                allow_private_network=allow_private_network,
            )
        except SSRFBlockedError as exc:
            return _blocked_result(target, f"证书探测目标不安全: {exc}")
        certificate = _collect_certificate(
            cert_host or parsed.hostname or target.host,
            cert_port or parsed.port or 443,
            cert_address,
            verify_tls=options.verify_tls,
            timeout_seconds=options.timeout_seconds,
        )

    status_ok = _status_matches(options, status_code)
    keyword_ok = _keyword_matches(options, body_preview)
    error_kind = "none"
    error_message = ""
    if not status_ok:
        error_kind = "status_mismatch"
        error_message = f"非预期状态码: {_status_label(status_code)}"
    elif not keyword_ok:
        error_kind = "keyword_mismatch"
        error_message = (
            f'页面包含关键词 "{options.keyword}"'
            if options.keyword_invert
            else f'页面未包含关键词 "{options.keyword}"'
        )

    return ProbeResult(
        ok=status_ok and keyword_ok,
        kind=target.kind,
        latency_ms=latency_ms,
        status_code=status_code,
        error_kind=error_kind,
        error_message=error_message,
        body_preview=body_preview,
        certificate=certificate,
        final_url=current_url if redirects else "",
    )


def _read_body_preview(response) -> str:
    """按上限读取响应体前缀，避免把超大页面整个读入内存。"""
    chunks: list[bytes] = []
    read_bytes = 0
    for chunk in response.iter_content(chunk_size=8192):
        if not chunk:
            continue
        chunks.append(chunk)
        read_bytes += len(chunk)
        if read_bytes >= MAX_PROBE_RESPONSE_BYTES:
            break
    raw = b"".join(chunks)[:MAX_PROBE_RESPONSE_BYTES]
    encoding = response.encoding or "utf-8"
    try:
        text = raw.decode(encoding, errors="replace")
    except LookupError:
        text = raw.decode("utf-8", errors="replace")
    return text[:MAX_PROBE_BODY_PREVIEW_CHARS]


def _probe_tcp(
    target: ProbeTarget,
    options: ProbeOptions,
    *,
    allow_private_network: bool,
) -> ProbeResult:
    """执行一次 TCP 端口连通性探测。"""
    port = target.port or (443 if target.scheme == "https" else 80)
    try:
        address = _resolve_probe_address(
            target.host, port, allow_private_network=allow_private_network
        )
    except SSRFBlockedError as exc:
        return _blocked_result(target, f"探测目标不安全: {exc}")

    started_at = time.monotonic()
    try:
        with socket.create_connection((address, port), timeout=options.timeout_seconds):
            pass
    except socket.timeout:
        return _failed_result(
            target, "timeout", f"TCP 连接超时: {target.host}:{port}",
            latency_ms=_elapsed_ms(started_at),
        )
    except OSError as exc:
        return _failed_result(
            target, "connect_failure", f"TCP 连接失败: {exc}",
            latency_ms=_elapsed_ms(started_at),
        )
    return ProbeResult(
        ok=True,
        kind=target.kind,
        latency_ms=_elapsed_ms(started_at),
    )


def _probe_ping(
    target: ProbeTarget,
    options: ProbeOptions,
    *,
    allow_private_network: bool,
) -> ProbeResult:
    """用系统 ``ping`` 执行一次 ICMP 可达性探测。

    宿主不会为此引入原始套接字实现；缺少 ping 二进制时返回明确错误而不是
    伪造成功。``subprocess`` 只在这里以固定参数形式使用，不接受插件拼接。
    """
    try:
        address = _resolve_probe_address(
            target.host, None, allow_private_network=allow_private_network
        )
    except SSRFBlockedError as exc:
        return _blocked_result(target, f"探测目标不安全: {exc}")

    is_windows = platform.system().lower() == "windows"
    count_flag = "-n" if is_windows else "-c"
    timeout_flag = "-w" if is_windows else "-W"
    timeout_seconds = max(1, int(round(options.timeout_seconds)))
    started_at = time.monotonic()
    try:
        completed = subprocess.run(
            ["ping", count_flag, "1", timeout_flag, str(timeout_seconds), address],
            capture_output=True,
            text=True,
            timeout=timeout_seconds + 5,
            check=False,
        )
    except FileNotFoundError:
        return _failed_result(
            target, "unsupported", "宿主未安装 ping 命令，无法执行 ICMP 探测",
            latency_ms=_elapsed_ms(started_at),
        )
    except subprocess.TimeoutExpired:
        return _failed_result(
            target, "timeout", "ICMP 探测超时",
            latency_ms=_elapsed_ms(started_at),
        )
    except OSError as exc:
        return _failed_result(
            target, "internal_error", f"ICMP 探测执行失败: {exc}",
            latency_ms=_elapsed_ms(started_at),
        )

    latency_ms = _elapsed_ms(started_at)
    if completed.returncode == 0:
        return ProbeResult(ok=True, kind=target.kind, latency_ms=latency_ms)
    stderr = (completed.stderr or completed.stdout or "").strip()
    return _failed_result(
        target, "connect_failure", f"ICMP 不可达: {stderr or '主机无响应'}",
        latency_ms=latency_ms,
    )


def _probe_dns(
    target: ProbeTarget,
    options: ProbeOptions,
    *,
    allow_private_network: bool,
) -> ProbeResult:
    """执行一次 DNS 记录查询，可指定解析服务器。"""
    import dns.exception
    import dns.resolver

    record_type = options.dns_record_type.upper()
    resolver = dns.resolver.Resolver()
    if options.dns_server:
        try:
            dns_address = _resolve_probe_address(
                options.dns_server, 53, allow_private_network=allow_private_network
            )
        except SSRFBlockedError as exc:
            return _blocked_result(target, f"DNS 服务器不安全: {exc}")
        resolver.nameservers = [dns_address]

    started_at = time.monotonic()
    try:
        answers = resolver.resolve(target.host, record_type, lifetime=options.timeout_seconds)
        records = tuple(str(item)[:256] for item in answers)
    except dns.resolver.NXDOMAIN:
        return _failed_result(
            target, "dns_failure", f"DNS 记录不存在: {target.host}",
            latency_ms=_elapsed_ms(started_at),
        )
    except dns.resolver.NoAnswer:
        return _failed_result(
            target, "dns_failure", f"无 DNS 应答: {target.host} ({record_type})",
            latency_ms=_elapsed_ms(started_at),
        )
    except dns.exception.Timeout:
        return _failed_result(
            target, "timeout", f"DNS 查询超时: {target.host}",
            latency_ms=_elapsed_ms(started_at),
        )
    except dns.exception.DNSException as exc:
        return _failed_result(
            target, "dns_failure", f"DNS 查询失败: {exc}",
            latency_ms=_elapsed_ms(started_at),
        )

    return ProbeResult(
        ok=bool(records),
        kind=target.kind,
        latency_ms=_elapsed_ms(started_at),
        error_kind="none" if records else "dns_failure",
        error_message="" if records else "DNS 查询未返回记录",
        dns_records=records[:20],
    )


def _probe_tls(
    target: ProbeTarget,
    options: ProbeOptions,
    *,
    allow_private_network: bool,
) -> ProbeResult:
    """只做 TLS 握手并回报证书摘要，不建立 HTTP 会话。"""
    port = target.port or 443
    try:
        address = _resolve_probe_address(
            target.host, port, allow_private_network=allow_private_network
        )
    except SSRFBlockedError as exc:
        return _blocked_result(target, f"探测目标不安全: {exc}")

    started_at = time.monotonic()
    certificate = _collect_certificate(
        target.host,
        port,
        address,
        verify_tls=options.verify_tls,
        timeout_seconds=options.timeout_seconds,
    )
    latency_ms = _elapsed_ms(started_at)
    if certificate is None:
        return _failed_result(
            target, "tls_failure", "未能读取对端证书",
            latency_ms=latency_ms,
        )
    return ProbeResult(
        ok=True,
        kind=target.kind,
        latency_ms=latency_ms,
        certificate=certificate,
    )


_PROBE_HANDLERS = {
    "http": _probe_http,
    "tcp": _probe_tcp,
    "ping": _probe_ping,
    "dns": _probe_dns,
    "tls": _probe_tls,
}


def execute_probe(
    target: ProbeTarget,
    options: ProbeOptions | None = None,
    *,
    allow_private_network: bool = False,
) -> ProbeResult:
    """执行单次探测并返回结构化结论。

    :param target: 探测目标。
    :param options: 探测选项；``None`` 表示使用默认值。
    :param allow_private_network: 是否允许私网目标；为 ``False`` 时只接受公网地址。
    :return: 探测结论；任何内部异常都转换为 ``internal_error`` 结果。
    """
    if not isinstance(target, ProbeTarget):
        raise TypeError("target 必须是 ProbeTarget")
    resolved_options = options if options is not None else ProbeOptions()
    if not isinstance(resolved_options, ProbeOptions):
        raise TypeError("options 必须是 ProbeOptions 或 None")
    handler = _PROBE_HANDLERS.get(target.kind)
    if handler is None:
        return _failed_result(target, "unsupported", f"不支持的探测类型: {target.kind}")
    try:
        return handler(
            target,
            resolved_options,
            allow_private_network=bool(allow_private_network),
        )
    except Exception as exc:  # noqa: BLE001 — 探测失败不能拖垮宿主调度线程
        return _failed_result(
            target, "internal_error", f"探测执行异常: {exc}",
        )


def validate_target_for_egress(
    target: ProbeTarget,
    *,
    allow_private_network: bool,
    hosts: tuple[str, ...] = (),
    ports: tuple[int, ...] = (),
) -> None:
    """按网络出口声明校验探测目标。

    出口主机/端口白名单先于地址校验；随后按 ``allow_private_network``
    决定是否接受私网地址。回环与云元数据地址始终被拒绝。

    :raises SSRFBlockedError: 目标不在出口允许范围内。
    """
    host = target.host.strip().lower().rstrip(".")
    if hosts and not _host_allowed(host, hosts):
        raise SSRFBlockedError(f"网络出口不允许 host: {host}")
    if not host:
        raise SSRFBlockedError("探测目标主机为空")
    port = target.port
    if ports:
        effective_port = port or (443 if target.scheme == "https" else 80)
        if effective_port not in ports:
            raise SSRFBlockedError(f"网络出口不允许 port: {effective_port}")
    _resolve_probe_address(host, port, allow_private_network=allow_private_network)


def _host_allowed(host: str, patterns: tuple[str, ...]) -> bool:
    """按 ``*`` / ``?`` 通配匹配出口主机白名单。"""
    import fnmatch

    for pattern in patterns:
        normalized = str(pattern or "").strip().lower().rstrip(".")
        if not normalized:
            continue
        if normalized == "*" or fnmatch.fnmatchcase(host, normalized):
            return True
    return False


__all__ = [
    "DEFAULT_PROBE_USER_AGENT",
    "MAX_PROBE_RESPONSE_BYTES",
    "execute_probe",
    "validate_target_for_egress",
]
