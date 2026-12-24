"""HTTPS package proxy egress with DNS pinning and explicit private origins."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

import httpx

from src.apps.core.validation.network_rules import (
    ResolvedOutboundUrl, SSRFBlockedError, resolve_outbound_url,
)


_PRIVATE_MIRROR_NETWORKS = tuple(map(ipaddress.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
)))
_METADATA_ADDRESSES = frozenset(map(ipaddress.ip_address, ("fd00:ec2::254", "fd20:ce::254")))


def origin(url: str) -> tuple[str, str, int]:
    if not isinstance(url, str) or any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise SSRFBlockedError("无效的上游 URL")
    try:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None:
            raise SSRFBlockedError("上游必须使用不含凭证的 HTTPS 地址")
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port or 443
    except ValueError as error:
        raise SSRFBlockedError("无效的上游 URL") from error
    if not host or host == "localhost" or host.endswith(".localhost") or host == "localhost.localdomain":
        raise SSRFBlockedError("上游不得访问本机")
    return "https", host, port


def resolve_target(url: str, *, private_origins=()) -> ResolvedOutboundUrl:
    target_origin = origin(url)
    target = resolve_outbound_url(url, allow_schemes=("https",))
    if (target.scheme, target.host, target.port) != target_origin:
        raise SSRFBlockedError("上游解析目标不匹配")
    address = ipaddress.ip_address(target.address)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if (address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast
            or address in _METADATA_ADDRESSES):
        raise SSRFBlockedError("上游不得访问本机、链路本地或组播地址")
    if address.is_global:
        return target
    allowed_private = any(address in network for network in _PRIVATE_MIRROR_NETWORKS
                          if address.version == network.version)
    if allowed_private and target_origin in private_origins:
        return target
    raise SSRFBlockedError("索引返回的地址不得访问未配置的私有或保留网络")


class PinnedTransport(httpx.BaseTransport):
    """Connect to one checked IP while keeping original HTTPS Host and SNI."""

    def __init__(self, target: ResolvedOutboundUrl, *, inner=None):
        self.target = target
        self.inner = inner if inner is not None else httpx.HTTPTransport(verify=True, trust_env=False)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if origin(str(request.url)) != (self.target.scheme, self.target.host, self.target.port):
            raise SSRFBlockedError("固定连接拒绝未解析的上游地址")
        headers = httpx.Headers(request.headers)
        headers["Host"] = request.url.netloc.decode("ascii")
        pinned = httpx.Request(
            request.method, request.url.copy_with(host=self.target.address),
            headers=headers, stream=request.stream,
            extensions={**request.extensions, "sni_hostname": self.target.host},
        )
        return self.inner.handle_request(pinned)

    def close(self) -> None:
        self.inner.close()


def client_for(target: ResolvedOutboundUrl, *, timeout, headers=None) -> httpx.Client:
    return httpx.Client(
        transport=PinnedTransport(target), timeout=timeout, headers=headers,
        follow_redirects=False, trust_env=False,
    )
