"""节点跨进程在线状态查询服务。"""

from __future__ import annotations

from src.apps.node_manager.utils.node_cache import is_node_gateway_online


def is_node_online(node_uuid: str, *, persisted_online: bool | None = None) -> bool:
    """优先读取 Go Gateway 路由映射 ``sm:gw:route:<uuid>``，并在不可用时回退到持久化状态。"""
    return is_node_gateway_online(node_uuid, persisted_online=persisted_online)
