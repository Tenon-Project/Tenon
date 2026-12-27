import json
import uuid

from drf_spectacular.utils import OpenApiTypes, extend_schema
from rest_framework.permissions import IsAuthenticated
from src.apps.core.guard.contracts import (
    GuardRequired,
    PreflightResult,
    ReceiptInvalid,
)
from src.apps.core.guard.presentation import preflight_to_dict
from src.util.drf_views import SerializerAPIView
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import PERM_COMMAND_EXECUTE, PERM_COMMAND_READ
from src.util.sse_stream import SSEPollResult, polling_sse_response

from src.apps.group.commandExecution.api import execute
from src.apps.group.commandExecution.serializers import (
    ClusterActionExecuteResponseSerializer,
    ClusterActionExecuteSerializer,
    ClusterActionsListResponseSerializer,
    ExecuteAbortSerializer,
    ExecuteCreateSerializer,
    ExecuteCreateResponseSerializer,
    ExecuteDeleteQuerySerializer,
    ExecuteInfoResponseSerializer,
    ExecuteListQuerySerializer,
    ExecuteListResponseSerializer,
    ExecuteMessageResponseSerializer,
    ExecuteNodeResultsResponseSerializer,
    ExecuteProgressResponseSerializer,
    ExecuteResultResponseSerializer,
)


TERMINAL_EXECUTION_PHASES = {"completed", "failed", "aborted"}


def _guard_headers(request) -> tuple[str, bool]:
    """读取 Guard 回执与异步标记请求头。"""
    receipt = str(request.headers.get("X-Guard-Receipt") or "").strip()
    async_flag = str(request.headers.get("X-Guard-Async") or "").strip().lower() in {
        "1", "true", "yes",
    }
    return receipt, async_flag


def _guard_required_response(exc: GuardRequired):
    """把 Guard 预检拦截转换为 428 响应。"""
    from src.util.response_serializers import api_fail

    result = exc.args[0] if exc.args else None
    data = (
        preflight_to_dict(result)
        if isinstance(result, PreflightResult)
        else None
    )
    return api_fail(
        message="该操作需要确认或审批",
        code="GUARD_REQUIRED",
        http_status=428,
        data=data,
    )


def _build_execution_progress_payload(task):
    """构建指令执行进度 SSE 事件载荷。"""
    running = max(
        int(task.total_nodes or 0)
        - int(task.succeeded or 0)
        - int(task.failed or 0)
        - int(task.skipped or 0),
        0,
    )
    return {
        "type": "progress",
        "task_id": str(task.uuid),
        "phase": task.phase,
        "total_nodes": task.total_nodes,
        "succeeded": task.succeeded,
        "failed": task.failed,
        "skipped": task.skipped,
        "running": running,
        "started_at": task.started_at.isoformat() if task.started_at else None,
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
        "abort_reason": task.abort_reason,
        "strategy": task.strategy,
    }


class ExecuteListCreateAPIView(SerializerAPIView):
    """指令执行任务列表与创建视图。"""

    query_serializer_classes = {"get": ExecuteListQuerySerializer}
    request_serializer_classes = {"post": ExecuteCreateSerializer}
    response_serializer_classes = {
        "get": ExecuteListResponseSerializer,
        "post": ExecuteCreateResponseSerializer,
    }

    @extend_schema(parameters=[ExecuteListQuerySerializer], responses=ExecuteListResponseSerializer)
    def get(self, request):
        """获取指令执行任务列表。"""
        return execute.getResultList(request)

    @extend_schema(request=ExecuteCreateSerializer, responses=ExecuteCreateResponseSerializer)
    def post(self, request):
        """创建新的指令执行任务。"""
        return execute.createTask(request)


class ExecuteDetailAPIView(SerializerAPIView):
    """指令执行任务详情与删除视图。"""

    query_serializer_classes = {"delete": ExecuteDeleteQuerySerializer}
    request_serializer_classes = {"delete": ExecuteDeleteQuerySerializer}
    response_serializer_classes = {
        "get": ExecuteInfoResponseSerializer,
        "delete": ExecuteMessageResponseSerializer,
    }

    @extend_schema(responses=ExecuteInfoResponseSerializer)
    def get(self, request, task_uuid):
        """获取指令执行任务详情。"""
        return execute.getCommandInfo(request, task_uuid=task_uuid)

    @extend_schema(parameters=[ExecuteDeleteQuerySerializer], request=None, responses=ExecuteMessageResponseSerializer)
    def delete(self, request, task_uuid):
        """删除指令执行任务。"""
        return execute.deleteByUUID(request, task_uuid=task_uuid)


class ExecuteNodeResultsAPIView(SerializerAPIView):
    """指令执行节点结果列表视图。"""

    response_serializer_class = ExecuteNodeResultsResponseSerializer

    @extend_schema(responses=ExecuteNodeResultsResponseSerializer)
    def get(self, request, task_uuid):
        """获取指令执行节点结果列表。"""
        return execute.getNodeResultList(request, task_uuid=task_uuid)


class ExecuteResultAPIView(SerializerAPIView):
    """指令执行结果视图。"""

    response_serializer_class = ExecuteResultResponseSerializer

    @extend_schema(responses=ExecuteResultResponseSerializer)
    def get(self, request, task_uuid):
        """获取指令执行结果。"""
        return execute.getResult(request, task_uuid=task_uuid)


class ExecuteDownloadAPIView(SerializerAPIView):
    """指令执行结果下载视图。"""

    @extend_schema(responses=OpenApiTypes.BINARY)
    def get(self, request, task_uuid):
        """下载指令执行结果文件。"""
        return execute.downloadResult(request, task_uuid=task_uuid)


class ExecuteAbortAPIView(SerializerAPIView):
    """指令执行任务中止视图。"""

    request_serializer_classes = {"post": ExecuteAbortSerializer}
    response_serializer_classes = {"post": ExecuteMessageResponseSerializer}

    @extend_schema(request=ExecuteAbortSerializer, responses=ExecuteMessageResponseSerializer)
    def post(self, request, task_uuid):
        """中止指令执行任务。"""
        return execute.abortTask(request, task_uuid=task_uuid)


class ExecuteProgressAPIView(SerializerAPIView):
    """指令执行任务进度视图。"""

    response_serializer_classes = {"get": ExecuteProgressResponseSerializer}

    @extend_schema(responses=ExecuteProgressResponseSerializer)
    def get(self, request, task_uuid):
        """获取指令执行任务进度。"""
        return execute.getTaskProgress(request, task_uuid=task_uuid)


class ExecuteRetryFailedAPIView(SerializerAPIView):
    """指令执行失败节点重试视图。"""

    permission_classes = [IsAuthenticated]
    response_serializer_classes = {"post": ExecuteMessageResponseSerializer}

    @extend_schema(request=None, responses=ExecuteMessageResponseSerializer)
    @api_permission(PERM_COMMAND_EXECUTE)
    def post(self, request, task_uuid):
        """重试指令执行失败的节点。"""
        from src.apps.group.commandExecution.services.execute_service import ExecuteService
        from src.apps.user_manager.util.userUtils import get_user_by_id
        from src.util.requestUtils import get_user_id_from_request
        from src.util.response_serializers import api_fail, api_success

        user = get_user_by_id(get_user_id_from_request(request))
        if not user:
            return api_fail(message="用户不存在", http_status=403)
        guard_receipt, guard_async = _guard_headers(request)
        try:
            new_task = ExecuteService.retry_failed_command_task(
                task_uuid=task_uuid,
                user=user,
                guard_receipt=guard_receipt,
                guard_async=guard_async,
            )
        except GuardRequired as exc:
            return _guard_required_response(exc)
        except ReceiptInvalid as exc:
            return api_fail(message=str(exc), code=exc.code, http_status=400)
        except PermissionError as exc:
            # PermissionError 有两类来源，均需透传真实文案而不统一成 403：
            # 审批门控拦截（"命令被审批系统拦截"）；
            # 并发守卫（"该任务已有进行中的重试任务"）。
            # 两者均为业务态拦截，返回 409/400 语义不必然正确，沿用 403
            # 但透传 message 以避免"无权限操作该组"的误导。
            return api_fail(message=str(exc) or "当前无权限操作该节点组", http_status=403)
        except ValueError as exc:
            return api_fail(message=str(exc))
        if new_task is None:
            return api_success(message="没有需要重试的失败节点")
        return api_success(
            data={"task_uuid": str(new_task.uuid), "status": new_task.phase},
            http_status=202 if new_task.phase == "paused" else 200,
        )


class ExecuteStreamAPIView(SerializerAPIView):
    """指令执行进度 SSE 流视图。"""

    permission_classes = [IsAuthenticated]

    @extend_schema(responses=OpenApiTypes.OBJECT)
    @api_permission(PERM_COMMAND_READ)
    def get(self, request, task_uuid):
        """通过 SSE 流式推送指令执行进度。"""
        from src.apps.group.commandExecution.services.execute_service import ExecuteService
        from src.apps.user_manager.util.userUtils import get_user_by_id
        from src.util.requestUtils import get_user_id_from_request
        from src.util.response_serializers import api_fail

        task = ExecuteService.get_task_progress(task_uuid)
        if not task:
            return api_fail(message="指令不存在")

        # IDOR 防护：校验用户对任务所属组的访问权限
        user = get_user_by_id(get_user_id_from_request(request))
        if user and task.group_id:
            from src.apps.group.manager.models import Node_Group
            try:
                group = Node_Group.objects.get(id=task.group_id)
                from src.apps.group.manager.services.group_resolver import _user_can_access_group
                from src.apps.core.authz.service import default_authorization_service as authz
                if not authz.is_superuser(user) and not _user_can_access_group(user, group):
                    return api_fail(message="无权查看该任务", http_status=403)
            except Node_Group.DoesNotExist:
                return api_fail(message="任务所属集群不存在", http_status=404)

        task_uuid_str = str(task.uuid)

        last_snapshot: list[str | None] = [None]

        def produce_progress() -> SSEPollResult:
            """读取一次指令执行进度快照；仅在变化时产出事件。"""
            current_task = ExecuteService.get_task_progress(task_uuid_str)
            if not current_task:
                return SSEPollResult(events=(
                    ("execution.progress", {
                        "type": "progress",
                        "task_id": task_uuid_str,
                        "phase": "missing",
                    }),
                ), done=True)

            payload = _build_execution_progress_payload(current_task)
            events: list[tuple[str, object]] = []
            snapshot_json = json.dumps(payload, ensure_ascii=False)
            if snapshot_json != last_snapshot[0]:
                last_snapshot[0] = snapshot_json
                events.append(("execution.progress", payload))
            terminal = current_task.phase in TERMINAL_EXECUTION_PHASES
            if terminal:
                events.append(("done", payload))
            return SSEPollResult(events=tuple(events), done=terminal)

        return polling_sse_response(produce_progress, request=request)


class ClusterActionsListAPIView(SerializerAPIView):
    """GET 列出所有已注册的集群动作。"""
    permission_classes = [IsAuthenticated]
    response_serializer_classes = {"get": ClusterActionsListResponseSerializer}

    @extend_schema(responses=ClusterActionsListResponseSerializer)
    def get(self, request):
        """获取已注册集群动作列表。"""
        return self._list_actions(request)

    @staticmethod
    def _list_actions(request):
        """根据用户权限过滤并返回可见的集群动作。"""
        from dataclasses import asdict
        from src.apps.core.authz.service import default_authorization_service as authz
        from src.apps.core.modules.registry import default_module_registry
        from src.apps.core.contracts.auth import AuthPrincipal
        from src.util.response_serializers import api_success

        actions = default_module_registry.get_all_cluster_actions()
        principal = getattr(request, "principal", None)
        visible = []
        for action in actions:
            if action.required_permission:
                if isinstance(principal, AuthPrincipal):
                    if not authz.check_principal(principal, action.required_permission).allowed:
                        continue
                elif getattr(request, "user", None) is not None:
                    if not authz.check_user_permission(request.user, action.required_permission):
                        continue
                else:
                    continue
            visible.append({
                "action_id": action.action_id,
                "label": action.label,
                "description": action.description,
                "params": [asdict(p) for p in action.params],
                "icon": action.icon,
                "risk_level": action.risk_level,
                "required_permission": action.required_permission,
                "provider_id": action.provider_id,
            })
        return api_success(data=visible)


class ClusterActionExecuteAPIView(SerializerAPIView):
    """POST 执行指定集群动作。"""
    permission_classes = [IsAuthenticated]
    request_serializer_classes = {"post": ClusterActionExecuteSerializer}
    response_serializer_classes = {"post": ClusterActionExecuteResponseSerializer}

    @extend_schema(request=ClusterActionExecuteSerializer, responses=ClusterActionExecuteResponseSerializer)
    def post(self, request, action_id: str):
        """执行指定的集群动作。"""
        return self._execute_action(request, action_id)

    @staticmethod
    def _execute_action(request, action_id: str):
        """校验权限与参数后提交集群动作执行任务。"""
        from src.apps.core.authz.resource import default_resource_authz_service
        from src.apps.core.authz.service import default_authorization_service as authz
        from src.apps.core.modules.registry import default_module_registry
        from src.apps.group.commandExecution.services.action_validator import (
            validate_action_params,
            sanitize_action_params,
        )
        from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
        from src.apps.user_manager.util.userUtils import get_user_by_id
        from src.util.requestUtils import get_user_id_from_request
        from src.util.response_serializers import api_success, api_fail, i18n_text
        from src.util.messages import MSG_PERMISSION_DENIED

        provider = default_module_registry.get_cluster_action_provider(action_id)
        if not provider:
            return api_fail(
                message=f"未找到动作: {action_id}",
                code="ACTION_NOT_FOUND",
                http_status=404,
            )

        action_spec = None
        for spec in provider.get_actions():
            if spec.action_id == action_id:
                action_spec = spec
                break
        if not action_spec:
            return api_fail(
                message=f"未找到动作: {action_id}",
                code="ACTION_NOT_FOUND",
                http_status=404,
            )

        req_data = request.validated_data
        group_id = req_data.get("group_id")
        node_uuids = req_data.get("node_uuids", [])
        raw_params = req_data.get("params", {})

        # 权限检查（在调用 provider 之前）：按目标集群/节点走 ResourceAuthzService
        if action_spec.required_permission:
            uid = get_user_id_from_request(request)
            user = get_user_by_id(uid)
            if not user:
                return api_fail(
                    message=i18n_text(MSG_PERMISSION_DENIED, fallback="权限不足"),
                    code="PERMISSION_DENIED",
                    http_status=403,
                )
            if group_id:
                allowed = default_resource_authz_service.can_group(user, group_id, action_spec.required_permission)
            else:
                allowed = authz.check_user_permission(user, action_spec.required_permission)
            if not allowed:
                return api_fail(
                    message=i18n_text(MSG_PERMISSION_DENIED, fallback="权限不足"),
                    code="PERMISSION_DENIED",
                    http_status=403,
                )

        if not group_id:
            return api_fail(message="缺少 group_id 参数")
        if not node_uuids:
            return api_fail(message="缺少 node_uuids 参数")

        validated_params, errors = validate_action_params(action_spec, raw_params)
        if errors:
            return api_fail(message="; ".join(errors), code="INVALID_PARAMS")

        sanitized_params = sanitize_action_params(action_spec, validated_params)

        # 节点权限过滤（IDOR 防护）
        uid = get_user_id_from_request(request)
        user = get_user_by_id(uid)
        if not user:
            return api_fail(message="用户不存在")
        authorized_uuids = node_membership_repo.filter_nodes_by_permission(
            node_uuids,
            user,
            permission_code=action_spec.required_permission or "node.view",
        )
        unauthorized = set(node_uuids) - authorized_uuids
        if unauthorized:
            return api_fail(
                message="无权限访问以下节点: "
                + ", ".join(sorted(str(item) for item in unauthorized)),
                code="NODE_PERMISSION_DENIED",
                http_status=403,
            )

        from src.apps.group.commandExecution.services.action_execution_service import (
            ClusterActionIdempotencyConflict,
            ClusterActionExecutionService,
        )

        idempotency_key = req_data.get("idempotency_key") or str(uuid.uuid4())
        guard_receipt, guard_async = _guard_headers(request)
        try:
            submission = ClusterActionExecutionService.submit(
                action_id=action_id,
                group_id=group_id,
                node_uuids=list(authorized_uuids),
                params=sanitized_params,
                user=user,
                idempotency_key=idempotency_key,
                guard_receipt=guard_receipt,
                guard_async=guard_async,
            )
        except GuardRequired as exc:
            return _guard_required_response(exc)
        except ReceiptInvalid as exc:
            return api_fail(
                message=str(exc),
                code=exc.code,
                http_status=400,
            )
        except ClusterActionIdempotencyConflict as exc:
            return api_fail(
                message=str(exc),
                code="IDEMPOTENCY_CONFLICT",
                http_status=409,
            )
        except PermissionError as exc:
            return api_fail(
                message=str(exc) or "当前无权限操作该节点组",
                code="GROUP_PERMISSION_DENIED",
                http_status=403,
            )
        except ValueError as exc:
            return api_fail(message=str(exc), code="ACTION_SUBMISSION_FAILED")

        return api_success(data={
            "task_uuid": str(submission.task.uuid),
            "action_id": submission.action_id,
            "status": submission.status,
            "idempotency_key": submission.idempotency_key,
        }, http_status=202 if submission.status == "awaiting_guard" else 200)
