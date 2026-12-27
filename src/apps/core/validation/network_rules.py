"""出站网络目标解析与固定 — 连接层共享模块。

提供 DNS 解析 + 固定出站目标（pinning），供所有需要发起外部网络请求的模块复用。
调用方必须用固定后的地址建连（见 ``pinned_requests_session`` /
``pinned_urllib3_poolmanager``），防止校验与建连之间 DNS 再次解析
（防 DNS rebinding）。

本模块不做 IP 归属限制：私网/内网/回环等地址均可解析，实际连接与否由
调用方的权限与业务策略裁决。插件沙箱出口校验仍保留在
``apps/plugin/core/network_policy.py``（含 host allowlist、
``allow_private_network``、``TENON_OUTBOUND_EXEMPT_IPS`` 等）。
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3 import PoolManager
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

from src.apps.core.validation.errors import ValidationIssue


PRIVATE_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
})

METADATA_IPS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
})

#: 部署层登记的豁免 IP / CIDR 列表（``TENON_OUTBOUND_EXEMPT_IPS``，逗号分隔）。
#: 供插件沙箱出口策略（``apps/plugin/core/network_policy.py``）判定放行；
#: 列表为空时没有任何豁免。
_EXEMPT_IP_ENV = "TENON_OUTBOUND_EXEMPT_IPS"


def _load_exempt_networks() -> tuple[ipaddress._BaseNetwork, ...]:
    """解析豁免环境变量；非法条目告警并跳过（不让错误配置静默放行全部）。"""
    raw = str(os.getenv(_EXEMPT_IP_ENV) or "")
    networks: list[ipaddress._BaseNetwork] = []
    for item in raw.split(","):
        entry = item.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            from src.util.logger import Log

            Log.warning(f"[NetworkRules] 豁免 IP 配置无效，已忽略: {entry}")
    return tuple(networks)


EXEMPT_NETWORKS: tuple[ipaddress._BaseNetwork, ...] = _load_exempt_networks()


def is_exempt_ip(ip: ipaddress._BaseAddress) -> bool:
    """IP 是否落在部署层登记的豁免范围内。"""
    if not EXEMPT_NETWORKS:
        return False
    return any(ip in network for network in EXEMPT_NETWORKS)


def reload_exempt_networks() -> tuple[ipaddress._BaseNetwork, ...]:
    """重新读取豁免配置（测试或运行期改环境变量后刷新模块级缓存）。"""
    global EXEMPT_NETWORKS
    EXEMPT_NETWORKS = _load_exempt_networks()
    return EXEMPT_NETWORKS

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class SSRFBlockedError(PermissionError):
    """出站目标被 SSRF 策略拦截。"""


@dataclass(frozen=True)
class ResolvedOutboundHost:
    """一次 DNS 解析后可安全使用的固定出站目标。"""

    host: str
    address: str
    port: int | None = None


@dataclass(frozen=True)
class ResolvedOutboundUrl(ResolvedOutboundHost):
    """包含 URL scheme 的固定 HTTP(S) 出站目标。"""

    url: str = ""
    scheme: str = ""


def _validate_hostname_syntax(host: str) -> None:
    """在 DNS 查询前拒绝不是网络主机名的输入。

    ``socket.getaddrinfo`` 的实现随平台不同；不能把它当作输入校验器。
    这一步也避免调用方在 resolver 被替换或异常降级时把命令片段等内容
    继续传给下游网络库。
    """
    if len(host) > 253 or any(not _HOSTNAME_LABEL_RE.fullmatch(label) for label in host.split(".")):
        raise SSRFBlockedError(f"网络目标 host 格式无效: {host}")


def resolve_outbound_host(host: str, port: int | None = None) -> ResolvedOutboundHost:
    """解析并固定一个出站目标，供真实连接直接使用。

    所有解析结果均被固定，防止同一域名在连接时解析到不同地址
    （防 DNS rebinding）。调用方不得再传原始域名给 socket / requests / SMTP
    等连接库，应使用本方法返回的固定地址。

    Args:
        host: 主机名或 IP 字面量。
        port: 可选端口号，仅做范围校验。

    Returns:
        固定后的出站目标。

    Raises:
        SSRFBlockedError: 目标为空、格式无效或 DNS 解析失败时抛出。
    """
    if port is not None:
        try:
            port = int(port)
        except (TypeError, ValueError) as exc:
            raise SSRFBlockedError(f"端口无效: {port}") from exc
        if not 1 <= port <= 65535:
            raise SSRFBlockedError(f"端口超出范围: {port}")
    host = (host or "").lower().rstrip(".")
    if not host:
        raise SSRFBlockedError("网络目标 host 为空")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return ResolvedOutboundHost(host=host, address=str(ip), port=port)
    _validate_hostname_syntax(host)
    try:
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"网络目标 DNS 解析失败: {host}") from exc
    resolved_addresses: list[str] = []
    for item in addresses:
        value = str(ipaddress.ip_address(item[4][0]))
        if value not in resolved_addresses:
            resolved_addresses.append(value)
    if not resolved_addresses:
        raise SSRFBlockedError(f"网络目标 DNS 解析为空: {host}")
    return ResolvedOutboundHost(host=host, address=resolved_addresses[0], port=port)


def resolve_outbound_url(
    url: str,
    *,
    allow_schemes: tuple[str, ...] = ("http", "https"),
) -> ResolvedOutboundUrl:
    """解析 HTTP(S) URL 并返回与 DNS 结果绑定的连接目标。"""
    parsed = urlparse(str(url or ""))
    scheme = parsed.scheme.lower()
    if scheme not in allow_schemes:
        raise SSRFBlockedError(f"URL scheme 不允许: {parsed.scheme}")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("URL 不允许包含凭据")
    host = (parsed.hostname or "").lower()
    if not host:
        raise SSRFBlockedError("URL 缺少 host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"URL 端口无效: {url}") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    resolved = resolve_outbound_host(host, port)
    return ResolvedOutboundUrl(
        host=resolved.host,
        address=resolved.address,
        port=port,
        url=str(url),
        scheme=scheme,
    )


def _pinned_connection_type(base_type, address: str):
    """创建只向已验证 IP 建 TCP 连接、仍以原 Host 做 TLS/SNI 的连接类。"""

    class PinnedConnection(base_type):
        """把连接目标固定为已验证 IP 的连接类。"""

        def _new_conn(self):
            """以固定地址替代原主机名建立连接。"""
            self._dns_host = address
            return super()._new_conn()

    return PinnedConnection


def _pinned_pool_type(base_pool_type, base_connection_type, address: str):
    """动态构造使用固定地址连接类的连接池类型。"""
    return type(
        f"Pinned{base_pool_type.__name__}",
        (base_pool_type,),
        {"ConnectionCls": _pinned_connection_type(base_connection_type, address)},
    )


def pinned_urllib3_poolmanager(target: ResolvedOutboundUrl) -> PoolManager:
    """创建保留原始 Host/SNI、但 TCP 固定连接到已验证 IP 的连接池。

    供不经 Requests 的 SDK（例如 S3 SDK）复用，避免它们在校验之后自行做
    第二次 DNS 解析。

    urllib3 2.8 起 ``PoolManager.__init__`` 只接受 ``num_pools`` /
    ``headers`` / ``**connection_pool_kw``，``pool_classes_by_scheme`` 变为
    构造后的实例属性。直接作为关键字参数传入会抛 ``PoolKey.__new__()
    got an unexpected keyword argument``，因此这里先建池再覆盖该属性。
    """
    manager = PoolManager(num_pools=1, maxsize=10, block=False)
    manager.pool_classes_by_scheme = {
        "http": _pinned_pool_type(HTTPConnectionPool, HTTPConnection, target.address),
        "https": _pinned_pool_type(HTTPSConnectionPool, HTTPSConnection, target.address),
    }
    return manager


class _PinnedHTTPAdapter(HTTPAdapter):
    """Requests adapter: hostname 保留给 Host/SNI，TCP 强制连到已解析 IP。"""

    def __init__(self, target: ResolvedOutboundUrl):
        """保存固定出站目标供建连与请求校验使用。"""
        self._target = target
        super().__init__()

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        """构造 PoolManager 并替换为固定地址连接池。"""
        # urllib3 2.8 起 PoolManager 只接受 num_pools/headers/**connection_pool_kw，
        # pool_classes_by_scheme 必须构造后赋值，否则会触发 PoolKey 参数错误。
        self.poolmanager = PoolManager(num_pools=connections, maxsize=maxsize, block=block, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _pinned_pool_type(HTTPConnectionPool, HTTPConnection, self._target.address),
            "https": _pinned_pool_type(HTTPSConnectionPool, HTTPSConnection, self._target.address),
        }

    def send(self, request, **kwargs):
        """拒绝与固定目标不一致的请求，其余交给父类发送。

        Raises:
            SSRFBlockedError: 请求的 scheme/host/port 与固定目标不一致或端口无效。
        """
        parsed = urlparse(request.url)
        try:
            request_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError as exc:
            raise SSRFBlockedError("URL 端口无效") from exc
        if (
            parsed.scheme.lower() != self._target.scheme
            or (parsed.hostname or "").lower().rstrip(".") != self._target.host
            or request_port != self._target.port
        ):
            raise SSRFBlockedError("固定出站会话拒绝未解析目标")
        return super().send(request, **kwargs)


def pinned_requests_session(target: ResolvedOutboundUrl) -> requests.Session:
    """返回禁止环境代理、仅允许访问指定已解析目标的 Requests 会话。"""
    session = requests.Session()
    session.trust_env = False
    session.mount(f"{target.scheme}://", _PinnedHTTPAdapter(target))
    return session


def validate_outbound_url(url: str, *, allow_schemes: tuple[str, ...] = ("http", "https"), field: str = "url") -> list[ValidationIssue]:
    """校验出站 URL 是否安全（SSRF 防护）。

    兼容旧 ``validate_public_endpoint`` 签名，返回 ValidationIssue 列表而非抛异常。

    Args:
        url: 待校验的 URL。
        allow_schemes: 允许的 scheme。
        field: 字段名（用于错误信息）。

    Returns:
        校验问题列表，空列表表示通过。
    """
    parsed = urlparse(str(url or ""))
    if parsed.scheme.lower() not in allow_schemes:
        return [ValidationIssue(code="INVALID_SCHEME", message="只允许 http/https", field=field)]
    if parsed.username or parsed.password:
        return [ValidationIssue(code="SSRF_BLOCKED", message="URL 不允许包含凭据", field=field)]
    host = (parsed.hostname or "").lower()
    if not host:
        return [ValidationIssue(code="SSRF_BLOCKED", message="URL 缺少 host", field=field)]
    try:
        resolve_outbound_host(host)
    except SSRFBlockedError as exc:
        return [ValidationIssue(code="SSRF_BLOCKED", message=str(exc), field=field)]
    return []


def assert_outbound_url(url: str, *, allow_schemes: tuple[str, ...] = ("http", "https")) -> str:
    """校验出站 URL 并在失败时抛出 SSRFBlockedError。

    Args:
        url: 待校验的 URL。
        allow_schemes: 允许的 scheme。

    Returns:
        通过校验的原始 URL。

    Raises:
        SSRFBlockedError: 校验失败时抛出。
    """
    resolve_outbound_url(url, allow_schemes=allow_schemes)
    return url


def assert_outbound_host(host: str, port: int | None = None) -> str:
    """校验出站主机名（非 URL，用于数据库/Redis/SMTP 等连接）。

    Args:
        host: 主机名或 IP。
        port: 端口号（仅做范围校验）。

    Returns:
        通过校验的主机名。

    Raises:
        SSRFBlockedError: 校验失败时抛出。
    """
    host = (host or "").strip()
    if not host:
        raise SSRFBlockedError("主机名不能为空")
    if port is not None:
        try:
            p = int(port)
        except (TypeError, ValueError):
            raise SSRFBlockedError(f"端口无效: {port}")
        if p < 1 or p > 65535:
            raise SSRFBlockedError(f"端口超出范围: {p}")
    return resolve_outbound_host(host, port).host


# 向后兼容旧签名
def validate_public_endpoint(url: str, field: str = "url") -> list[ValidationIssue]:
    """向后兼容的出站 URL 校验入口。"""
    return validate_outbound_url(url, field=field)
