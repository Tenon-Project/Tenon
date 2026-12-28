"""容器镜像模块订阅的节点生命周期事件。"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from zlib import crc32

from channels.db import database_sync_to_async

from src.apps.plugin.core.event_bus import Event, EventBus
from src.util.logger import Log

_registry_sync_pools = tuple(
    ThreadPoolExecutor(max_workers=1, thread_name_prefix=f"registry-sync-{index}")
    for index in range(4)
)


def sync_registry_accounts_to_node(node_uuid: str) -> bool:
    """延迟导入 ORM 业务层，避免 AppConfig 初始化产生模型导入环。

    Args:
        node_uuid: 目标节点 UUID。

    Returns:
        同步命令是否成功发送。
    """
    from src.apps.container_image.api.registry_account_manager import (
        sync_registry_accounts_to_node as sync_registry_accounts,
    )

    return sync_registry_accounts(node_uuid)


async def _sync_registry_accounts_when_node_online(event: Event) -> None:
    """处理节点上线事件并向对应节点补同步仓库账户。

    Args:
        event: ``node.online`` 事件对象。
    """
    data = event.data
    if not isinstance(data, dict):
        return
    node_uuid = str(data.get("uuid") or "").strip()
    if not node_uuid:
        return
    pool = _registry_sync_pools[crc32(node_uuid.lower().encode()) % len(_registry_sync_pools)]
    sent = await database_sync_to_async(
        sync_registry_accounts_to_node, thread_sensitive=False, executor=pool,
    )(node_uuid)
    if not sent:
        Log.warning(f"节点上线后的仓库账户同步未发送: node_uuid={node_uuid}")


def register_node_online_registry_sync() -> None:
    """注册一次节点上线后的仓库账户补同步。"""
    event_bus = EventBus()
    if any(
        subscriber["plugin_id"] == "container_image"
        and subscriber["handler"] is _sync_registry_accounts_when_node_online
        for subscriber in event_bus.get_subscribers("node.online")
    ):
        return
    event_bus.subscribe(
        "node.online",
        "container_image",
        _sync_registry_accounts_when_node_online,
    )
