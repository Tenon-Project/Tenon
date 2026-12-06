"""插件访问节点公开服务时使用的通用 DTO。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class NodeTcpRelayHandle:
    """宿主管理的节点 TCP relay 不可变句柄。"""

    plugin_id: str
    relay_id: str
    bind_host: str
    bind_port: int
    public_host: str
    target_node_uuid: str
    target_port: int
    pid: int
    running: bool


__all__ = ('NodeTcpRelayHandle',)
