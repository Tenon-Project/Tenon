"""PyPI 镜像适配：按单源选择共享安全出站通道。"""
from __future__ import annotations

from collections.abc import Collection, Mapping
import httpx
from src.apps.core.outbound import transport
from src.apps.core.outbound.credentials import decrypt_pair
from src.apps.core.outbound.proxy import ProxyRoute
from src.apps.core.outbound.proxy import checked_address
from src.apps.core.outbound.transport import PinnedTransport, client_for, origin
from src.apps.core.validation.network_rules import ResolvedOutboundUrl, resolve_outbound_url
from src.apps.package_proxy.models import Mirror
from urllib.parse import urlsplit

PROXY_SECRET_DOMAIN = "pip_mirror_proxy_credential"


def resolve_pypi_hop(url: str, initial: str, permitted_hosts: Collection[str], *,
                     private_origins: Collection[tuple[str,str,int]]=()) -> ResolvedOutboundUrl:
    """PyPI 跳转只接受同源或公网 CDN；连接实际使用的正是此次校验固定的 IP。

    跨源无论是否在域名列表均不得进入私网。此约定不适用于 OS 仓库。
    """
    logical = origin(url)
    same_origin = logical == origin(initial)
    target = resolve_target(url, private_origins=private_origins if same_origin else ())
    if not same_origin or urlsplit(url).netloc.lower() not in permitted_hosts:
        checked_address(target.address, private_allowed=same_origin and logical in private_origins)
    return target


def resolve_target(url: str, *, private_origins: Collection[tuple[str,str,int]]=()) -> ResolvedOutboundUrl:
    """沿用包源登记的私网授权。"""
    return transport.resolve_target(url, private_origins=private_origins, resolver=resolve_outbound_url)


def mirror_client(target: ResolvedOutboundUrl, mirror: Mirror | None, *,
                  timeout: float | httpx.Timeout, headers: Mapping[str,str] | None=None) -> httpx.Client:
    """无代理调用与既有 PyPI 一致；代理口令不进入上游请求头。"""
    if not mirror or not mirror.proxy_url:
        return client_for(target,timeout=timeout,headers=headers)
    auth = decrypt_pair(PROXY_SECRET_DOMAIN, mirror.encrypted_proxy_credentials) if mirror.has_proxy_credentials else None
    return client_for(target,timeout=timeout,headers=headers,proxy=ProxyRoute(mirror.proxy_url,auth))
