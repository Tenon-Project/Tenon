from datetime import timedelta

from django.http import HttpResponse
from django.utils import timezone

from src.apps.audit.models import Audit
from src.apps.cluster_maintenance.serializers import ClusterMaintenanceCreateSerializer, ManualReleaseSerializer
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceRun, Node
from src.apps.node_manager.services.cluster_maintenance import (
    ClusterMaintenanceError,
    ClusterMaintenanceRequest,
    ClusterMaintenanceService,
    run_to_dict,
)
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.drf_views import SerializerAPIView
from src.util.permissions import (
    PERM_EXECUTE_CLUSTER_MAINTENANCE,
    PERM_RELEASE_CLUSTER_MAINTENANCE,
    PERM_VIEW_CLUSTER_MAINTENANCE,
)
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _user(request):
    """返回请求对应的已登录用户，无法解析时抛出 ``ClusterMaintenanceError``。

    Args:
        request: 传入的 DRF/Django HTTP 请求。

    Returns:
        解析出的已认证用户实例。

    Raises:
        ClusterMaintenanceError: 无法从请求解析用户时抛出，错误码 ``TOKEN_MISSING``、HTTP 403。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise ClusterMaintenanceError("TOKEN_MISSING", "账户未登录", 403)
    return user


def _can_access_run(user, run: ClusterMaintenanceRun) -> bool:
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
        return getattr(run, "requested_by_id", None) == getattr(user, "id", None)
    existing_nodes = list(Node.objects.filter(uuid__in=target_ids))
    if not existing_nodes:
        # 历史任务的目标节点已全部删除时，允许原发起人查看历史记录。
        return getattr(run, "requested_by_id", None) == getattr(user, "id", None)
    return all(is_node_available_for_user(user, node, permission_code="node.maintenance.read") for node in existing_nodes)


def _run_for_user(user, run_id) -> ClusterMaintenanceRun:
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
    if not _can_access_run(user, run):
        raise ClusterMaintenanceError("PERMISSION_DENIED", "当前无权限访问该集群维护任务", 403)
    return run


def _run_data(run: ClusterMaintenanceRun) -> dict[str, object]:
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
                for node_run in batch.node_runs.all().order_by("node_run_id")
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
                for gate in batch.health_gates.all().order_by("check_name")
            ],
        }
        for batch in run.batches.all().order_by("ordinal")
    ]
    return data


class RunListCreateAPIView(SerializerAPIView):
    """列出可访问滚动维护任务并创建新任务的 API 视图。"""

    request_serializer_classes = {"post": ClusterMaintenanceCreateSerializer}

    def get(self, request):
        """查询当前用户可访问的近期滚动维护任务列表。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            包含序列化任务列表的成功响应，或业务错误响应。
        """
        try:
            user = _user(request)
            if not authz.check_user_permission(user, PERM_VIEW_CLUSTER_MAINTENANCE):
                raise ClusterMaintenanceError("PERMISSION_DENIED", "没有查看集群维护的权限", 403)
            runs = (
                ClusterMaintenanceRun.objects.prefetch_related("batches__node_runs", "batches__health_gates")
                .order_by("-created_at")[:100]
            )
            return api_success(data=[_run_data(run) for run in runs if _can_access_run(user, run)])
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)

    def post(self, request):
        """创建并提交新的滚动维护任务。

        Args:
            request: 携带已校验维护请求载荷的 HTTP 请求。

        Returns:
            包含新建任务数据的成功响应（HTTP 202），或业务错误响应。
        """
        try:
            user = _user(request)
            if not authz.check_user_permission(user, PERM_EXECUTE_CLUSTER_MAINTENANCE):
                raise ClusterMaintenanceError("PERMISSION_DENIED", "没有执行集群维护的权限", 403)
            data = request.validated_data
            node_uuids = tuple(str(value) for value in data["node_uuids"])
            nodes = list(Node.objects.filter(uuid__in=node_uuids))
            if len(nodes) != len(node_uuids):
                raise ClusterMaintenanceError("CLUSTER_TARGET_NOT_FOUND", "存在不存在的目标节点", 404)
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
            return api_success(data=_run_data(run), http_status=202)
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


class RunDetailAPIView(SerializerAPIView):
    """返回单个滚动维护任务完整详情的 API 视图。"""

    def get(self, request, run_id):
        """获取指定滚动维护任务的详细状态。

        Args:
            request: 传入的 HTTP 请求。
            run_id: 滚动维护任务 UUID。

        Returns:
            包含任务序列化详情的成功响应，或业务错误响应。
        """
        try:
            user = _user(request)
            if not authz.check_user_permission(user, PERM_VIEW_CLUSTER_MAINTENANCE):
                raise ClusterMaintenanceError("PERMISSION_DENIED", "没有查看集群维护的权限", 403)
            run = _run_for_user(user, run_id)
            run = (
                ClusterMaintenanceRun.objects.prefetch_related("batches__node_runs", "batches__health_gates")
                .get(run_id=run.run_id)
            )
            return api_success(data=_run_data(run))
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


class RunTimelineAPIView(SerializerAPIView):
    """按集群维护节点范围读取对应审计记录，不借用全局审计查看权限。"""

    def get(self, request, run_id):
        """按时间顺序返回指定滚动维护任务的审计时间线。

        Args:
            request: 传入的 HTTP 请求。
            run_id: 滚动维护任务 UUID。

        Returns:
            最多包含 200 条时间线记录的成功响应，或业务错误响应。
        """
        try:
            user = _user(request)
            if not authz.check_user_permission(user, PERM_VIEW_CLUSTER_MAINTENANCE):
                raise ClusterMaintenanceError("PERMISSION_DENIED", "没有查看集群维护的权限", 403)
            run = _run_for_user(user, run_id)
            records = (
                Audit.objects.select_related("extension")
                .filter(
                    action_id="node_manager.cluster_maintenance",
                    extension__target_type="cluster_maintenance_run",
                    extension__target_id=str(run.run_id),
                )
                .order_by("time", "id")[:200]
            )
            return api_success(data=[
                {
                    "audit_id": record.id,
                    "phase": str(record.extension.payload.get("phase", ""))[:64],
                    "status": str(record.extension.payload.get("status", ""))[:64],
                    "content": record.content,
                    "time": record.time,
                }
                for record in records
            ])
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


class RunCancelAPIView(SerializerAPIView):
    """取消活跃滚动维护任务的 API 视图。"""

    def post(self, request, run_id):
        """取消指定的滚动维护任务。

        Args:
            request: 传入的 HTTP 请求。
            run_id: 滚动维护任务 UUID。

        Returns:
            包含更新后任务状态的成功响应（HTTP 202），或业务错误响应。
        """
        try:
            user = _user(request)
            if not authz.check_user_permission(user, PERM_EXECUTE_CLUSTER_MAINTENANCE):
                raise ClusterMaintenanceError("PERMISSION_DENIED", "没有取消集群维护的权限", 403)
            run = _run_for_user(user, run_id)
            return api_success(data=run_to_dict(ClusterMaintenanceService.cancel(str(run.run_id))), http_status=202)
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


class BatchManualReleaseAPIView(SerializerAPIView):
    """人工放行滚动维护任务中已暂停批次的 API 视图。"""

    request_serializer_classes = {"post": ManualReleaseSerializer}

    def post(self, request, run_id, batch_id):
        """附带审计原因人工放行指定维护批次。

        Args:
            request: 携带已校验放行原因的 HTTP 请求。
            run_id: 所属滚动维护任务 UUID。
            batch_id: 待放行维护批次 UUID。

        Returns:
            包含批次 ID 与状态的成功响应（HTTP 202），或业务错误响应。
        """
        try:
            user = _user(request)
            if not authz.check_user_permission(user, PERM_RELEASE_CLUSTER_MAINTENANCE):
                raise ClusterMaintenanceError("PERMISSION_DENIED", "没有人工放行集群维护的权限", 403)
            run = _run_for_user(user, run_id)
            batch = ClusterMaintenanceBatch.objects.filter(batch_id=batch_id, run=run).first()
            if batch is None:
                raise ClusterMaintenanceError("CLUSTER_BATCH_NOT_FOUND", "维护批次不存在", 404)
            batch = ClusterMaintenanceService.manual_release(str(batch.batch_id), actor=user, reason=request.validated_data["reason"])
            return api_success(data={"batch_id": str(batch.batch_id), "status": batch.status}, http_status=202)
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
