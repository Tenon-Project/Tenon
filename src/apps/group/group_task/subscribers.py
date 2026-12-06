"""DAG 事件订阅 —— 监听任务完成事件，触发下游任务"""
from __future__ import annotations

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.events.bus import default_event_bus
from src.apps.group.events import ClusterEventTypes
from src.apps.group.group_task.models import GroupTask
from src.apps.group.group_task.services.dag_service import DAGService
from src.apps.plugin.core.registry import PluginRegistry
from src.apps.workers.task_queue import TaskQueue
from src.util.logger import Log


def _on_task_finished(event: DomainEvent) -> None:
    """任务完成事件处理器 —— 触发 DAG 下游任务。"""
    payload = event.payload
    if not isinstance(payload, dict):
        return

    task_uuid = payload.get("task_uuid")
    success = payload.get("success", False)

    if not task_uuid:
        return

    try:
        task = GroupTask.objects.get(uuid=task_uuid)
    except GroupTask.DoesNotExist:
        Log.warning(f"DAG 订阅: 任务 {task_uuid} 不存在，跳过下游触发")
        return

    # 审批通知 hook — 通知任务完成
    try:
        from src.apps.core.approval.hooks import notify_approval_hook
        notify_approval_hook("on_command_complete", {
            "task_uuid": task_uuid,
            "success": success,
            "task_name": task.name,
        })
    except Exception as exc:
        Log.warning(f"DAG 订阅: 审批完成通知 Hook 失败: {exc}")

    triggered = DAGService.trigger_downstream(task, success)
    for downstream_task in triggered:
        idempotency_key = f"dag:{event.event_id}:{downstream_task.uuid}"
        TaskQueue.enqueue(
            queue="group_task",
            task_type="run_group_task",
            payload={
                "task_uuid": str(downstream_task.uuid),
                "trigger_source": "dag",
                "upstream_task_uuid": str(task.uuid),
                "upstream_success": success,
            },
            idempotency_key=idempotency_key,
        )
        Log.info(f"DAG 编排: 已触发下游任务 {downstream_task.name}({downstream_task.uuid})")


def register_dag_subscribers() -> None:
    """注册 DAG 相关的事件订阅。"""
    default_event_bus.subscribe(
        ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED,
        _on_task_finished,
    )
