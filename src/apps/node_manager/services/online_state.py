"""节点跨进程在线状态查询服务。"""

from __future__ import annotations

from django.core.cache import cache

from src.util.cache_keys import CACHE_KEY_NODE_ONLINE


def is_node_online(node_uuid: str, *, persisted_online: bool | None = None) -> bool:
    """优先读取 Redis 会话锁，并在不可用时回退到持久化状态。"""

    normalized_uuid = str(node_uuid or "").strip()
    if not normalized_uuid:
        return False
    try:
        if cache.get(f"{CACHE_KEY_NODE_ONLINE}_{normalized_uuid}"):
            return True
    except Exception:
        pass
    if persisted_online is not None:
        return bool(persisted_online)

    from src.apps.node_manager.models import Node_BaseInfo

    return Node_BaseInfo.objects.filter(node__uuid=normalized_uuid, online=True).exists()
