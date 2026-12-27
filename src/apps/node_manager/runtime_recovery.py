"""节点运行时状态恢复：标记全部节点离线、清理运行时缓存并关闭进行中事件。"""
from __future__ import annotations

from dataclasses import dataclass
from django.apps import apps
from django.core.cache import cache
from django.utils import timezone

from src.apps.node_manager.utils.node_cache import delete_node_usage
from src.util.cache_keys import CACHE_PREFIX_NODE_ROUTE
from src.util.logger import Log
from src.util.redis_client import get_redis_client


@dataclass(frozen=True)
class NodeRuntimeRecoveryResult:
    """节点运行时状态恢复的统计结果。"""

    nodes_marked_offline: int
    cache_keys_deleted: int
    events_closed: int


def recover_node_runtime_state() -> NodeRuntimeRecoveryResult:
    """在显式操作命令后重置节点易变运行时状态。

    将全部节点标记离线、删除用量缓存与网关路由缓存，并关闭所有进行中的
    ``Node_Event``。

    Returns:
        本次恢复的统计结果 ``NodeRuntimeRecoveryResult``。
    """
    base_info_model = apps.get_model("node_manager", "Node_BaseInfo")
    event_model = apps.get_model("node_manager", "Node_Event")

    nodes_marked_offline = 0
    cache_keys_deleted = 0
    redis_client = None
    try:
        redis_client = get_redis_client()
    except Exception:
        redis_client = None

    for base_info in base_info_model.objects.select_related("node").all():
        node_uuid = str(base_info.node.uuid)
        if base_info.online:
            base_info.online = False
            base_info.save(update_fields=["online"])
            nodes_marked_offline += 1
        cache.delete(f"node_{node_uuid}_usage_last_update_time")
        delete_node_usage(node_uuid)
        cache.delete(f"{CACHE_PREFIX_NODE_ROUTE}{node_uuid.lower()}")
        if redis_client is not None:
            try:
                redis_client.delete(f"{CACHE_PREFIX_NODE_ROUTE}{node_uuid.lower()}")
            except Exception:
                pass
        cache_keys_deleted += 2

    events_closed = event_model.objects.filter(end_time=None).update(end_time=timezone.now())
    Log.info(
        "Node runtime recovery complete: "
        f"offline={nodes_marked_offline}, cache_deleted={cache_keys_deleted}, events_closed={events_closed}"
    )
    return NodeRuntimeRecoveryResult(
        nodes_marked_offline=nodes_marked_offline,
        cache_keys_deleted=cache_keys_deleted,
        events_closed=events_closed,
    )
