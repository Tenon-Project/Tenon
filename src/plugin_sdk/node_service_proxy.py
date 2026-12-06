"""受控节点服务 WebSocket 代理组件。"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from http.cookies import SimpleCookie
from typing import Protocol
from urllib.parse import parse_qsl, urlencode

import aiohttp
from asgiref.sync import sync_to_async
from channels.generic.websocket import AsyncWebsocketConsumer

from src.plugin_sdk.logger import Log


MAX_WEBSOCKET_FRAME_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class NodeServiceWebSocketTarget:
    """已由插件授权并由宿主解析的 WebSocket 上游目标。"""

    host: str
    port: int
    path: str
    headers: tuple[tuple[str, str], ...] = ()


class NodeServiceWebSocketResolver(Protocol):
    """插件提供的节点 WebSocket 目标解析回调。"""

    def __call__(
        self,
        resource_id: str,
        raw_token: str,
        proxy_path: str,
        query_string: str,
    ) -> NodeServiceWebSocketTarget:
        """校验票据并返回受控上游目标。"""
        ...


def _header_map(scope: Mapping[str, object]) -> dict[str, str]:
    """把 ASGI 请求头转换为小写字符串映射。"""
    result: dict[str, str] = {}
    raw_headers = scope.get('headers') or ()
    if not isinstance(raw_headers, (list, tuple)):
        return result
    for item in raw_headers:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        raw_name, raw_value = item
        if not isinstance(raw_name, bytes) or not isinstance(raw_value, bytes):
            continue
        result[raw_name.decode(errors='ignore').lower()] = raw_value.decode(errors='ignore')
    return result


def _cookie_value(headers: Mapping[str, str], cookie_name: str) -> str:
    """从请求 Cookie 中提取代理票据。"""
    raw_cookie = str(headers.get('cookie') or '')
    if not raw_cookie:
        return ''
    cookie = SimpleCookie()
    try:
        cookie.load(raw_cookie)
    except Exception:
        return ''
    morsel = cookie.get(cookie_name)
    return str(morsel.value if morsel is not None else '')


def _forward_headers(
    headers: Mapping[str, str],
    *,
    proxy_cookie_name: str,
) -> dict[str, str]:
    """转发必要浏览器头，并剥离插件代理 capability Cookie。"""
    result: dict[str, str] = {}
    user_agent = str(headers.get('user-agent') or '').strip()
    if user_agent:
        result['User-Agent'] = user_agent
    raw_cookie = str(headers.get('cookie') or '')
    if raw_cookie:
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            cookie = SimpleCookie()
        forwarded = tuple(
            f'{name}={morsel.value}'
            for name, morsel in cookie.items()
            if name != proxy_cookie_name
        )
        if forwarded:
            result['Cookie'] = '; '.join(forwarded)
    return result


def build_node_service_websocket_proxy_consumer(
    *,
    resolver: NodeServiceWebSocketResolver,
    cookie_name_resolver: Callable[[object], str],
) -> type[AsyncWebsocketConsumer]:
    """构建由插件回调授权的通用节点服务 WebSocket Consumer。"""

    class NodeServiceWebSocketProxyConsumer(AsyncWebsocketConsumer):
        """在 capability 票据校验后双向转发 WebSocket 帧。"""

        def __init__(self, *args: object, **kwargs: object) -> None:
            """初始化尚未连接的代理状态。"""
            super().__init__(*args, **kwargs)
            self._client_session: aiohttp.ClientSession | None = None
            self._upstream: aiohttp.ClientWebSocketResponse | None = None
            self._relay_task: asyncio.Task[None] | None = None

        async def connect(self) -> None:
            """校验票据、连接上游并接受浏览器连接。"""
            route = self.scope.get('url_route') or {}
            route_kwargs = route.get('kwargs') if isinstance(route, Mapping) else {}
            if not isinstance(route_kwargs, Mapping):
                route_kwargs = {}
            resource_id = str(route_kwargs.get('resource_id') or '')
            proxy_path = str(route_kwargs.get('proxy_path') or '')
            cookie_name = cookie_name_resolver(resource_id)
            headers = _header_map(self.scope)
            query_string = bytes(self.scope.get('query_string') or b'').decode(errors='ignore')
            query_pairs = tuple(parse_qsl(query_string, keep_blank_values=True))
            query_token = next(
                (value for key, value in query_pairs if key == 'proxy_token'),
                '',
            )
            raw_token = query_token or _cookie_value(headers, cookie_name)
            safe_query = urlencode(
                tuple((key, value) for key, value in query_pairs if key != 'proxy_token'),
                doseq=True,
            )
            if not resource_id or not raw_token:
                await self.close(code=4403)
                return
            try:
                target = await sync_to_async(resolver, thread_sensitive=True)(
                    resource_id,
                    raw_token,
                    proxy_path,
                    safe_query,
                )
                scheme_host = f'[{target.host}]' if ':' in target.host else target.host
                url = f'ws://{scheme_host}:{int(target.port)}{target.path}'
                forwarded_headers = _forward_headers(
                    headers,
                    proxy_cookie_name=cookie_name,
                )
                forwarded_headers.update({str(name): str(value) for name, value in target.headers})
                protocols = tuple(
                    item.strip()
                    for item in str(headers.get('sec-websocket-protocol') or '').split(',')
                    if item.strip()
                )
                timeout = aiohttp.ClientTimeout(total=None, sock_connect=15.0, sock_read=None)
                self._client_session = aiohttp.ClientSession(timeout=timeout)
                self._upstream = await self._client_session.ws_connect(
                    url,
                    headers=forwarded_headers,
                    protocols=protocols,
                    heartbeat=30.0,
                    max_msg_size=MAX_WEBSOCKET_FRAME_BYTES,
                )
            except Exception as exc:
                Log.warning(
                    '[node-service-ws-proxy] 上游连接失败 '
                    f'resource_id={resource_id} error={type(exc).__name__}: {exc}'
                )
                await self._close_upstream()
                await self.close(code=4403)
                return
            await self.accept(subprotocol=self._upstream.protocol or None)
            self._relay_task = asyncio.create_task(self._relay_from_upstream())

        async def receive(
            self,
            text_data: str | None = None,
            bytes_data: bytes | None = None,
        ) -> None:
            """把浏览器帧转发到节点服务。"""
            upstream = self._upstream
            if upstream is None or upstream.closed:
                await self.close(code=1011)
                return
            if text_data is not None:
                if len(text_data.encode('utf-8')) > MAX_WEBSOCKET_FRAME_BYTES:
                    await self.close(code=1009)
                    return
                await upstream.send_str(text_data)
            elif bytes_data is not None:
                if len(bytes_data) > MAX_WEBSOCKET_FRAME_BYTES:
                    await self.close(code=1009)
                    return
                await upstream.send_bytes(bytes_data)

        async def disconnect(self, close_code: int) -> None:
            """关闭上游连接并终止转发任务。"""
            relay_task = self._relay_task
            if relay_task is not None and relay_task is not asyncio.current_task():
                relay_task.cancel()
                with suppress(asyncio.CancelledError):
                    await relay_task
            await self._close_upstream()

        async def _relay_from_upstream(self) -> None:
            """把节点服务帧持续转发到浏览器。"""
            upstream = self._upstream
            if upstream is None:
                return
            try:
                async for message in upstream:
                    if message.type == aiohttp.WSMsgType.TEXT:
                        await self.send(text_data=str(message.data))
                    elif message.type == aiohttp.WSMsgType.BINARY:
                        await self.send(bytes_data=bytes(message.data))
                    elif message.type in {
                        aiohttp.WSMsgType.CLOSE,
                        aiohttp.WSMsgType.CLOSED,
                        aiohttp.WSMsgType.ERROR,
                    }:
                        break
            finally:
                await self.close(code=1000)

        async def _close_upstream(self) -> None:
            """幂等关闭 aiohttp 上游资源。"""
            upstream = self._upstream
            self._upstream = None
            if upstream is not None and not upstream.closed:
                await upstream.close()
            client_session = self._client_session
            self._client_session = None
            if client_session is not None and not client_session.closed:
                await client_session.close()

    return NodeServiceWebSocketProxyConsumer


__all__ = (
    'MAX_WEBSOCKET_FRAME_BYTES',
    'NodeServiceWebSocketResolver',
    'NodeServiceWebSocketTarget',
    'build_node_service_websocket_proxy_consumer',
)
