from __future__ import annotations

from dataclasses import dataclass
from django.apps import apps
from django.core.cache import cache
from django.utils import timezone

from src.util.cache_keys import CACHE_KEY_NODE_ONLINE
from src.util.logger import Log


@dataclass(frozen=True)
class NodeRuntimeRecoveryResult:
    nodes_marked_offline: int
    cache_keys_deleted: int
    events_closed: int


def recover_node_runtime_state() -> NodeRuntimeRecoveryResult:
    """Reset volatile node runtime state after an explicit operator command."""
    base_info_model = apps.get_model("node_manager", "Node_BaseInfo")
    event_model = apps.get_model("node_manager", "Node_Event")

    nodes_marked_offline = 0
    cache_keys_deleted = 0
    for base_info in base_info_model.objects.select_related("node").all():
        if base_info.online:
            base_info.online = False
            base_info.save(update_fields=["online"])
            nodes_marked_offline += 1
        cache.delete(f"node_{base_info.node.uuid}_usage_last_update_time")
        cache.delete(f"{CACHE_KEY_NODE_ONLINE}_{base_info.node.uuid}")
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
