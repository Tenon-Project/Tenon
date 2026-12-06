"""DomainEventBus → Plugin EventBus 桥接器

将核心 DomainEvent 转发到插件 EventBus，使插件能订阅集群事件。
桥接失败不影响主流程。
"""
from __future__ import annotations

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.events.bus import default_event_bus
from src.apps.group.events import ClusterEventTypes
from src.util.logger import Log

# 事件名映射: DomainEvent event_type → Plugin EventBus event_name
_EVENT_MAP = {
    ClusterEventTypes.CLUSTER_COMMAND_SUBMITTED: "command.submitted",
    ClusterEventTypes.CLUSTER_COMMAND_START: "command.executed",
    ClusterEventTypes.CLUSTER_COMMAND_OUTPUT: "command.output",
    ClusterEventTypes.CLUSTER_COMMAND_COMPLETED: "command.completed",
    ClusterEventTypes.CLUSTER_COMMAND_FAILED: "command.failed",
    ClusterEventTypes.FILE_DISTRIBUTION_CREATED: "file_distribution.created",
    ClusterEventTypes.GROUP_CREATED: "group.created",
    ClusterEventTypes.GROUP_UPDATED: "group.updated",
    ClusterEventTypes.GROUP_DELETED: "group.deleted",
    ClusterEventTypes.GROUP_TASK_EXECUTED: "group_task.executed",
    ClusterEventTypes.GROUP_TASK_COMPLETED: "group_task.completed",
    ClusterEventTypes.GROUP_TASK_FAILED: "group_task.failed",
    ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED: "task.completed",
    ClusterEventTypes.DRIFT_RUN_STARTED: "cluster.drift_run_started",
    ClusterEventTypes.FEDERATION_STEP_COMPLETED: "cluster.federation_step_completed",
    ClusterEventTypes.NODE_TAGS_CHANGED: "cluster.node.tags_changed",
}


def _bridge_to_plugin_bus(event: DomainEvent) -> None:
    """将 DomainEvent 转发到插件 EventBus"""
    from src.apps.plugin.core.event_bus import EventBus

    plugin_event_name = _EVENT_MAP.get(event.event_type)
    if not plugin_event_name:
        return
    try:
        EventBus().publish_sync(plugin_event_name, {
            "event_id": event.event_id,
            "event_type": event.event_type,
            "payload": event.payload,
            "aggregate_type": event.aggregate_type,
            "aggregate_id": event.aggregate_id,
        })
    except Exception as exc:
        Log.warning(
            f"DomainEvent bridge to plugin bus failed: "
            f"event_type={event.event_type}, event_id={event.event_id}, error={exc}"
        )


def register_bridge() -> None:
    """注册桥接订阅者"""
    for event_type in _EVENT_MAP:
        default_event_bus.subscribe(event_type, _bridge_to_plugin_bus)
