"""NodeServicePort — 插件受控访问在线节点公开服务。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from src.plugin_sdk.node_service import NodeTcpRelayHandle


@dataclass(frozen=True)
class NodeServiceTarget:
    """从认证节点连接解析出的不可变服务目标。"""

    plugin_id: str
    node_uuid: str
    host: str
    port: int


@dataclass(frozen=True)
class NodeServiceHttpResponse:
    """节点服务 HTTP 代理响应。"""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    content: bytes


class NodeServicePort(Protocol):
    """仅代理到在线节点认证对端的服务端口。"""

    def resolve_target(
        self,
        plugin_id: str,
        node_uuid: str,
        port: int,
    ) -> NodeServiceTarget:
        """解析受控节点服务目标。"""
        ...

    def request(
        self,
        plugin_id: str,
        node_uuid: str,
        port: int,
        *,
        method: str,
        path: str,
        headers: tuple[tuple[str, str], ...] = (),
        body: bytes = b'',
        timeout_seconds: float = 15.0,
    ) -> NodeServiceHttpResponse:
        """通过宿主向节点服务发送有界 HTTP 请求。"""
        ...

    def start_tcp_relay(
        self,
        plugin_id: str,
        relay_id: str,
        node_uuid: str,
        port: int,
    ) -> NodeTcpRelayHandle:
        """启动到在线节点公开端口的宿主管理 TCP relay。"""
        ...

    def stop_tcp_relay(self, plugin_id: str, relay_id: str) -> bool:
        """幂等停止插件拥有的单个 TCP relay。"""
        ...

    def stop_all_tcp_relays(self, plugin_id: str) -> int:
        """停止插件拥有的全部 TCP relay。"""
        ...
