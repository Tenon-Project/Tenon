"""单镜像出站代理：分别固定代理与镜像的地址，保留独立 TLS 验证身份。"""
from __future__ import annotations

import ipaddress
import ssl
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpcore
import httpx

from src.apps.core.validation.network_rules import (
    ResolvedOutboundHost, ResolvedOutboundUrl, SSRFBlockedError, resolve_outbound_host,
)

_DEFAULT_PORTS = {"http": 80, "https": 443, "socks5": 1080, "socks5h": 1080}
_PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
_METADATA = frozenset(map(ipaddress.ip_address, ("fd00:ec2::254", "fd20:ce::254")))


def checked_address(value: str, *, private_allowed: bool) -> str:
    """仅允许公网单播或明确授权的普通私网 IP。"""
    addr = ipaddress.ip_address(value)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_multicast or addr.is_link_local or addr.is_unspecified or addr.is_loopback or addr in _METADATA:
        raise SSRFBlockedError("出站端点地址不受信任")
    if addr.is_global or private_allowed and any(addr.version == net.version and addr in net for net in _PRIVATE):
        return str(addr)
    raise SSRFBlockedError("未授权访问该保留网段")


def proxy_endpoint(url: str) -> tuple[str, str, int]:
    """解析无用户名、密码、路径、查询参数的专用代理端点。"""
    if not isinstance(url, str) or len(url) > 500 or not url.isascii() or any(ord(c)<=32 or ord(c)==127 for c in url):
        raise ValueError("代理地址无效")
    if any(char in url for char in "\\?#%@"):
        raise ValueError("代理地址不得包含凭证、查询或转义")
    address = urlsplit(url)
    host = (address.hostname or "").lower().rstrip(".")
    if (address.scheme not in _DEFAULT_PORTS or not host or address.path not in ("", "/")
            or host=="localhost" or host.endswith(".localhost") or host=="localhost.localdomain"):
        raise ValueError("代理协议或主机无效")
    port = address.port
    if port == 0:
        raise ValueError("代理端口无效")
    return address.scheme, host, port or _DEFAULT_PORTS[address.scheme]


@dataclass(frozen=True)
class ProxyRoute:
    """代理的管理配置；敏感字段不参与对象字符串表示。"""

    url: str
    credentials: tuple[str, str] | None = field(default=None, repr=False)

    def resolve(self) -> tuple[str, ResolvedOutboundHost]:
        """在每次开连接前重新校验代理，并固定本次 TCP 目标。"""
        scheme, host, port = proxy_endpoint(self.url)
        found = resolve_outbound_host(host, port)
        ip = checked_address(found.address, private_allowed=True)
        return scheme, ResolvedOutboundHost(host, ip, port)


@dataclass(frozen=True)
class ProxyDnsTarget:
    """由可信调用方预先限定官方域名的目标；只在代理端解析 DNS。

    普通包源仍使用 ResolvedOutboundUrl 固定数字 IP，不可用此类型代替任意 URL 校验。
    """

    host: str
    port: int = 443

    @property
    def address(self) -> str:
        return self.host


class _TlsStream(httpcore.NetworkStream):
    """由连接阶段决定验证哪个逻辑主机，而不是对固定 IP 做错误的证书校验。"""

    def __init__(self, inner: httpcore.NetworkStream, names: tuple[tuple[str,str], ...]) -> None:
        self.inner, self.names = inner, names

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self.inner.read(max_bytes, timeout)

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.inner.write(buffer, timeout)

    def close(self) -> None:
        self.inner.close()

    def get_extra_info(self, info: str) -> object:
        return self.inner.get_extra_info(info)

    def start_tls(self, ssl_context: ssl.SSLContext, server_hostname: str | None = None,
                  timeout: float | None = None) -> httpcore.NetworkStream:
        """只允许预期的 TLS 跳数与主机顺序。"""
        if not self.names or server_hostname != self.names[0][0]:
            raise SSRFBlockedError("出站 TLS 目标不匹配")
        wrapped = self.inner.start_tls(ssl_context, self.names[0][1], timeout)
        return _TlsStream(wrapped, self.names[1:])


class _PinnedBackend(httpcore.NetworkBackend):
    """httpcore 的 TCP 连接只允许落到已解析的单个代理端点。"""

    def __init__(self, proxy: ResolvedOutboundHost, target: ResolvedOutboundUrl | ProxyDnsTarget, tls_proxy: bool) -> None:
        self.proxy = proxy
        self.names = (((proxy.host, proxy.host),) if tls_proxy else ()) + ((target.address, target.host),)

    def connect_tcp(self, host: str, port: int, timeout: float | None = None, local_address: str | None = None,
                    socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None) -> httpcore.NetworkStream:
        if (host, port) != (self.proxy.host, self.proxy.port) or local_address is not None:
            raise SSRFBlockedError("连接未登记的代理端点")
        stream = httpcore.SyncBackend().connect_tcp(self.proxy.address, port, timeout, socket_options=socket_options)
        return _TlsStream(stream, self.names)


_CORE_ERRORS = (httpcore.NetworkError, httpcore.TimeoutException, httpcore.ProxyError, httpcore.ProtocolError)


class _Body(httpx.SyncByteStream):
    """流式响应；释放连接由调用方的 with 边界管理。"""

    def __init__(self, response: httpcore.Response) -> None:
        self.response = response

    def __iter__(self) -> Iterator[bytes]:
        try:
            yield from self.response.iter_stream()
        except _CORE_ERRORS as exc:
            raise httpx.TransportError(type(exc).__name__) from exc

    def close(self) -> None:
        self.response.close()


class TunnelTransport(httpx.BaseTransport):
    """基于 httpcore 的 HTTPS-over-HTTP(S)/SOCKS；不使用环境代理或远程 DNS。"""

    def __init__(self, target: ResolvedOutboundUrl | ProxyDnsTarget, route: ProxyRoute, *,
                 tls: ssl.SSLContext | None = None) -> None:
        self.target = target
        scheme, proxy = route.resolve()
        context = tls if tls is not None else ssl.create_default_context()
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("代理要求完整的 TLS 证书校验")
        backend = _PinnedBackend(proxy, target, scheme=="https")
        auth = tuple(x.encode("utf-8") for x in route.credentials) if route.credentials else None
        url = httpcore.URL(scheme="socks5" if scheme.startswith("socks5") else scheme, host=proxy.host, port=proxy.port)
        if scheme.startswith("socks5"):
            self.pool = httpcore.SOCKSProxy(proxy_url=url, proxy_auth=auth, network_backend=backend, ssl_context=context)
        else:
            self.pool = httpcore.HTTPProxy(proxy_url=url, proxy_auth=auth, network_backend=backend, ssl_context=context,
                                           proxy_ssl_context=context if scheme=="https" else None)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """使用数字 IP 发 CONNECT/SOCKS 请求；TLS 和 HTTP Host 仍使用登记主机。"""
        if (request.url.scheme, request.url.host, request.url.port or 443) != (
                "https", self.target.host, self.target.port) or request.method not in ("GET", "HEAD"):
            raise SSRFBlockedError("未登记的包镜像请求")
        headers = httpx.Headers(request.headers)
        headers["host"] = request.url.netloc.decode("ascii")
        headers.pop("proxy-authorization", None)
        core = httpcore.Request(request.method, httpcore.URL(scheme="https",host=self.target.address,
            port=self.target.port,target=request.url.raw_path), headers=headers.raw, content=request.stream,
            extensions={"timeout": request.extensions.get("timeout",{})})
        try:
            response = self.pool.handle_request(core)
        except _CORE_ERRORS as exc:
            raise httpx.TransportError(type(exc).__name__) from exc
        return httpx.Response(response.status, headers=response.headers, stream=_Body(response))

    def close(self) -> None:
        self.pool.close()
