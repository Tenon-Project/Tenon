from datetime import timedelta

from django.utils import timezone

from src.apps.audit.models import Audit
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceRun, Node
from src.apps.node_manager.services.cluster_maintenance import (
    ClusterMaintenanceError,
    ClusterMaintenanceRequest,
    ClusterMaintenanceService,
    run_to_dict,
)
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.util.permissions import (
    PERM_EXECUTE_CLUSTER_MAINTENANCE,
    PERM_RELEASE_CLUSTER_MAINTENANCE,
    PERM_VIEW_CLUSTER_MAINTENANCE,
)


def can_access_run(user, run: ClusterMaintenanceRun) -> bool:
    """判断 ``user`` 是否有权访问滚动维护任务 ``run``。

    超级管理员始终允许访问；其余用户须对所有仍存在的目标节点具备
    ``node.maintenance.read`` 权限。若任务无目标快照或目标节点已全部删除，
    则仅允许原发起人查看。

    Args:
        user: 发起访问请求的已认证用户。
        run: 待校验的滚动维护任务。

    Returns:
        允许访问时返回 True，否则返回 False。
    """
    if authz.is_superuser(user):
        return True
    target_ids = tuple(str(item.get("node_uuid", "")) for item in run.target_snapshot if item.get("node_uuid"))
    if not target_ids:
        return run.requested_by_id == user.pk
    existing_nodes = list(Node.objects.filter(uuid__in=target_ids))
    if not existing_nodes:
        # 历史任务的目标节点已全部删除时，允许原发起人查看历史记录。
        return run.requested_by_id == user.pk
    return all(is_node_available_for_user(user, node, permission_code="node.maintenance.read") for node in existing_nodes)


def run_for_user(user, run_id) -> ClusterMaintenanceRun:
    """加载滚动维护任务并校验 ``user`` 的访问权限。

    Args:
        user: 发起访问请求的已认证用户。
        run_id: 目标滚动维护任务 UUID。

    Returns:
        匹配的 ``ClusterMaintenanceRun`` 实例。

    Raises:
        ClusterMaintenanceError: 任务不存在时返回 HTTP 404，无权访问时返回 HTTP 403。
    """
    run = ClusterMaintenanceRun.objects.filter(run_id=run_id).first()
    if run is None:
        raise ClusterMaintenanceError("CLUSTER_RUN_NOT_FOUND", "集群维护任务不存在", 404)
    if not can_access_run(user, run):
        raise ClusterMaintenanceError("PERMISSION_DENIED", "当前无权限访问该集群维护任务", 403)
    return run


def run_data(run: ClusterMaintenanceRun) -> dict[str, object]:
    """序列化滚动维护任务及其批次、节点执行与健康门禁详情。

    Args:
        run: 滚动维护任务实例（建议已预取关联批次、节点运行与健康门禁）。

    Returns:
        包含任务主体与嵌套批次详情的字典。
    """
    data = run_to_dict(run)
    data["batches"] = [
        {
            "batch_id": str(batch.batch_id),
            "ordinal": batch.ordinal,
            "status": batch.status,
            "attempt": batch.attempt,
            "target_snapshot": batch.target_snapshot,
            "health_deadline_at": batch.health_deadline_at,
            "manual_release_reason": batch.manual_release_reason,
            "manual_released_at": batch.manual_released_at,
            "nodes": [
                {
                    "node_run_id": str(node_run.node_run_id),
                    "node_uuid": str(node_run.node_id),
                    "status": node_run.status,
                    "attempt": node_run.attempt,
                    "maintenance_window_id": str(node_run.maintenance_window_id or ""),
                    "operation_request_id": str(node_run.operation_request_id or ""),
                    "recovery_action": node_run.recovery_action,
                    "result": node_run.result,
                    "error_code": node_run.error_code,
                    "error_message": node_run.error_message,
                    "deadline_at": node_run.deadline_at,
                    "completed_at": node_run.completed_at,
                }
                for node_run in sorted(batch.node_runs.all(), key=lambda row: row.node_run_id)
            ],
            "health_gates": [
                {
                    "result_id": str(gate.result_id),
                    "check_name": gate.check_name,
                    "status": gate.status,
                    "attempt": gate.attempt,
                    "result": gate.result,
                    "checked_at": gate.checked_at,
                    "deadline_at": gate.deadline_at,
                    "manual_release_reason": gate.manual_release_reason,
                }
                for gate in sorted(batch.health_gates.all(), key=lambda row: row.check_name)
            ],
        }
        for batch in sorted(run.batches.all(), key=lambda row: row.ordinal)
    ]
    return data


def submit_run(user, data):
    if not authz.check_user_permission(user, PERM_EXECUTE_CLUSTER_MAINTENANCE):
        raise ClusterMaintenanceError("PERMISSION_DENIED", "没有执行集群维护的权限", 403)
    node_uuids = tuple(str(value) for value in data["node_uuids"])
    nodes = list(Node.objects.filter(uuid__in=node_uuids))
    if len(nodes) != len(node_uuids):
        raise ClusterMaintenanceError("CLUSTER_TARGET_NOT_FOUND", "部分目标节点不存在", 404)
    if not all(is_node_available_for_user(user, node, permission_code="node.maintenance.execute") for node in nodes):
        raise ClusterMaintenanceError("PERMISSION_DENIED", "当前无权限对全部目标节点执行维护操作", 403)
    run = ClusterMaintenanceService.create(
        ClusterMaintenanceRequest(
            node_uuids=node_uuids,
            action_type=data["action_type"],
            action_snapshot=data["action_snapshot"],
            batch_size=data["batch_size"],
            canary=data["canary"],
            max_unavailable=data["max_unavailable"],
            idempotency_key=data["idempotency_key"],
            deadline_at=timezone.now() + timedelta(minutes=data["deadline_minutes"]),
            batch_percentage=data["batch_percentage"],
            max_concurrent=data["max_concurrent"],
            batch_interval_seconds=data["batch_interval_seconds"],
            health_policy=data["health_policy"],
        ),
        actor=user,
    )
    run = ClusterMaintenanceService.submit(str(run.run_id))
    run.refresh_from_db()
    return run_data(run)


def detail(user, run_id):
    if not authz.check_user_permission(user, PERM_VIEW_CLUSTER_MAINTENANCE):
        raise ClusterMaintenanceError("PERMISSION_DENIED", "没有查看集群维护的权限", 403)
    run = run_for_user(user, run_id)
    run = (
        ClusterMaintenanceRun.objects.prefetch_related("batches__node_runs", "batches__health_gates")
        .get(run_id=run.run_id)
    )
    return run_data(run)


def timeline(user, run_id, *, after_id=0, limit=200):
    if not authz.check_user_permission(user, PERM_VIEW_CLUSTER_MAINTENANCE):
        raise ClusterMaintenanceError("PERMISSION_DENIED", "没有查看集群维护的权限", 403)
    run = run_for_user(user, run_id)
    records = (
        Audit.objects.select_related("extension")
        .filter(
            id__gt=after_id,
            action_id="node_manager.cluster_maintenance",
            extension__target_type="cluster_maintenance_run",
            extension__target_id=str(run.run_id),
        )
        .order_by("id")[:limit]
    )
    return [
        {
            "audit_id": record.id,
            "phase": str(record.extension.payload.get("phase", ""))[:64],
            "status": str(record.extension.payload.get("status", ""))[:64],
            "content": record.content,
            "time": record.time,
        }
        for record in records
    ]


def cancel_run(user, run_id):
    if not authz.check_user_permission(user, PERM_EXECUTE_CLUSTER_MAINTENANCE):
        raise ClusterMaintenanceError("PERMISSION_DENIED", "没有取消集群维护的权限", 403)
    run = run_for_user(user, run_id)
    return run_to_dict(ClusterMaintenanceService.cancel(str(run.run_id)))


def release_batch(user, run_id, batch_id, reason):
    if not authz.check_user_permission(user, PERM_RELEASE_CLUSTER_MAINTENANCE):
        raise ClusterMaintenanceError("PERMISSION_DENIED", "没有人工放行集群维护的权限", 403)
    run = run_for_user(user, run_id)
    batch = ClusterMaintenanceBatch.objects.filter(batch_id=batch_id, run=run).first()
    if batch is None:
        raise ClusterMaintenanceError("CLUSTER_BATCH_NOT_FOUND", "维护批次不存在", 404)
    batch = ClusterMaintenanceService.manual_release(str(batch.batch_id), actor=user, reason=reason)
    return {"batch_id": str(batch.batch_id), "status": batch.status}


def list_runs(user, *, cursor=0, limit=20, status=None):
    if not authz.check_user_permission(user, PERM_VIEW_CLUSTER_MAINTENANCE):
        raise ClusterMaintenanceError("PERMISSION_DENIED", "没有查看集群维护的权限", 403)
    runs = ClusterMaintenanceRun.objects.order_by("-created_at", "-run_id")
    if status:
        runs = runs.filter(status=status)
    page = list(runs[cursor:cursor + limit + 1])
    items = [run_to_dict(run) for run in page[:limit] if can_access_run(user, run)]
    return items, cursor + limit if len(page) > limit else None
