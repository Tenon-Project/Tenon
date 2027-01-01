"""MCP 远程连接的公网固定地址传输。"""
from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore

import httpx2

from src.apps.agent.services.mcp_endpoint import resolve_endpoint
from src.apps.core.validation.network_rules import ResolvedOutboundUrl, SSRFBlockedError, resolve_outbound_url

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DNS_TIMEOUT_SECONDS = 5
_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="agent-mcp-dns")
_DNS_SLOTS = BoundedSemaphore(4)


class BoundedResponseStream(httpx2.AsyncByteStream):
    """限制一次 MCP 会话接收的数据总量并保留流式读取。"""

    def __init__(self, source: httpx2.AsyncByteStream, transport: PublicMcpTransport) -> None:
        """绑定响应流和会话级计数。"""
        self.source = source
        self.transport = transport

    async def __aiter__(self) -> AsyncIterator[bytes]:
        """逐块检查字节上限。"""
        async for chunk in self.source:
            self.transport.received += len(chunk)
            if self.transport.received > MAX_RESPONSE_BYTES:
                raise ValueError("MCP 响应超出大小限制")
            yield chunk

    async def aclose(self) -> None:
        """关闭底层响应流。"""
        await self.source.aclose()


class PublicMcpTransport(httpx2.AsyncBaseTransport):
    """只连接已验证的 IP，保留原始域名进行 TLS 校验。"""

    def __init__(self, target: ResolvedOutboundUrl) -> None:
        """创建不继承环境代理的有界连接池。"""
        self.target = target
        self.received = 0
        self.inner = httpx2.AsyncHTTPTransport(
            trust_env=False,
            limits=httpx2.Limits(max_connections=3, max_keepalive_connections=2),
        )

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        """限制每个请求的源，将 TCP 地址替换为固定解析结果。"""
        if (
            request.url.scheme != self.target.scheme
            or request.url.host.lower().rstrip(".") != self.target.host
            or (request.url.port or (443 if self.target.scheme == "https" else 80)) != self.target.port
            or request.url.userinfo
        ):
            raise SSRFBlockedError("MCP 请求不能离开已验证的服务地址")
        headers = httpx2.Headers(request.headers)
        headers["Host"] = request.url.netloc.decode("ascii")
        headers["Accept-Encoding"] = "identity"
        extensions = {**request.extensions, "sni_hostname": self.target.host}
        pinned = httpx2.Request(
            request.method,
            request.url.copy_with(host=self.target.address),
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )
        response = await self.inner.handle_async_request(pinned)
        if response.headers.get("content-encoding", "identity").lower() not in {"", "identity"}:
            await response.aclose()
            raise ValueError("MCP 响应不支持压缩编码")
        response.stream = BoundedResponseStream(response.stream, self)
        return response

    async def aclose(self) -> None:
        """释放连接池。"""
        await self.inner.aclose()


async def public_mcp_transport(endpoint_url: str) -> PublicMcpTransport:
    """在线程池解析服务地址，不阻塞异步协议会话。"""
    if not _DNS_SLOTS.acquire(blocking=False):
        raise SSRFBlockedError("MCP 地址解析请求过多，请稍后重试")
    try:
        if endpoint_url.lower().startswith("http://"):
            future = _DNS_EXECUTOR.submit(resolve_endpoint, endpoint_url)
        else:
            future = _DNS_EXECUTOR.submit(resolve_outbound_url, endpoint_url, allow_schemes=("https",))
    except RuntimeError:
        _DNS_SLOTS.release()
        raise
    future.add_done_callback(lambda completed, slots=_DNS_SLOTS: slots.release())
    target = await asyncio.wait_for(asyncio.wrap_future(future), timeout=DNS_TIMEOUT_SECONDS)
    return PublicMcpTransport(target)


class PinnedPublicTransport(httpx2.BaseTransport):
    """同步版公网固定地址传输（安装下载等同步链路复用）。

    与 `PublicMcpTransport` 同一套不变量：逐请求校验源未离开已验证
    目标，TCP 连接固定到解析出的公网 IP，保留原域名做 TLS SNI 与
    Host 头。丢弃 pin 地址会让 httpx 重新解析，等于把 SSRF 防护
    交给 DNS 竞态——安装下载必须走这里。
    """

    def __init__(self, target: ResolvedOutboundUrl) -> None:
        """创建不继承环境代理的连接池。"""
        self.target = target
        self.inner = httpx2.HTTPTransport(trust_env=False, limits=httpx2.Limits(max_connections=3, max_keepalive_connections=2))

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        """限制请求源并把 TCP 地址替换为固定解析结果。"""
        if (
            request.url.scheme != "https"
            or request.url.host.lower().rstrip(".") != self.target.host
            or (request.url.port or 443) != self.target.port
            or request.url.userinfo
        ):
            raise SSRFBlockedError("安装请求不能离开已验证的服务地址")
        headers = httpx2.Headers(request.headers)
        headers["Host"] = request.url.netloc.decode("ascii")
        headers["Accept-Encoding"] = "identity"
        pinned = httpx2.Request(
            request.method,
            request.url.copy_with(host=self.target.address),
            headers=headers,
            stream=request.stream,
            extensions={**request.extensions, "sni_hostname": self.target.host},
        )
        response = self.inner.handle_request(pinned)
        if response.headers.get("content-encoding", "identity").lower() not in {"", "identity"}:
            response.close()
            raise ValueError("安装响应不支持压缩编码")
        return response

    def close(self) -> None:
        """释放连接池。"""
        self.inner.close()


def pinned_public_transport(endpoint_url: str) -> PinnedPublicTransport:
    """解析公网地址并返回同步固定地址传输。"""
    return PinnedPublicTransport(resolve_outbound_url(endpoint_url, allow_schemes=("https",)))
