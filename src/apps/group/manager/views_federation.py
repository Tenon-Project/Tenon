"""集群联邦 API：仅负责 serializer、权限用例调用与响应。"""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass

from drf_spectacular.utils import extend_schema
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from src.util.drf_views import SerializerAPIView
from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request
from src.util.cache_keys import CACHE_TTL_WORKER_SCOPED_RESULT
from src.apps.user_manager.util.userUtils import get_user_by_id

from src.apps.group.manager.serializers_federation import (
    FederationCreateSerializer,
    FederationDetailResponseSerializer,
    FederationExecuteRequestSerializer,
    FederationExecuteResponseSerializer,
    FederationListResponseSerializer,
    FederationMessageResponseSerializer,
)
from src.apps.group.manager.services.federation_service import (
    FederationConflictError,
    FederationMutationSpec,
    FederationNotFoundError,
    FederationService,
)


def _request_actor(request):
    """从请求中解析当前操作用户实例。

    Args:
        request: DRF 请求对象。

    Returns:
        当前认证用户实例。
    """
    return get_user_by_id(get_user_id_from_request(request))


def _service_error_response(exc: Exception) -> Response:
    """将联邦领域异常映射为对应的 HTTP 错误响应。

    Args:
        exc: 服务层抛出的异常实例。

    Returns:
        携带对应状态码与消息的 DRF 响应。
    """
    if isinstance(exc, FederationNotFoundError):
        return Response({"code": 404, "message": str(exc)}, status=404)
    if isinstance(exc, FederationConflictError):
        return Response({"code": 409, "message": str(exc)}, status=409)
    if isinstance(exc, PermissionError):
        return Response({"code": 403, "message": str(exc)}, status=403)
    return Response({"code": 400, "message": str(exc)}, status=400)


@dataclass(frozen=True)
class FederationExecutionBinding:
    """绑定联邦执行请求参数与操作者身份的不可变值对象。"""
    actor_id: int
    federation_uuid: str
    shell: str
    base_path: str
    strategy_json: str
    abort_on_failure: bool

    @classmethod
    def from_validated(
        cls,
        *,
        actor,
        federation,
        validated_data: dict,
        strategy: dict,
    ) -> "FederationExecutionBinding":
        """根据已校验请求参数构建联邦执行绑定对象。

        Args:
            actor: 操作用户实例。
            federation: 集群联邦实例。
            validated_data: 经过序列化器校验的请求数据。
            strategy: 经过校验的执行策略字典。

        Returns:
            不可变的 ``FederationExecutionBinding`` 实例。
        """
        return cls(
            actor_id=int(actor.id),
            federation_uuid=str(federation.uuid),
            shell=str(validated_data["shell"]),
            base_path=str(validated_data.get("base_path", "")),
            strategy_json=json.dumps(
                strategy,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ),
            abort_on_failure=bool(validated_data.get("abort_on_failure", True)),
        )

    def fingerprint(self) -> str:
        """计算规范化执行参数的 SHA-256 指纹。

        Returns:
            十六进制 SHA-256 指纹字符串。
        """
        canonical = json.dumps(
            {
                "actor_id": self.actor_id,
                "federation_uuid": self.federation_uuid,
                "shell": self.shell,
                "base_path": self.base_path,
                "strategy": self.strategy_json,
                "abort_on_failure": self.abort_on_failure,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _execution_scope(federation, actor, request_fingerprint: str) -> dict:
    """构建写入 Worker 结果占位符的联邦作用域元数据。

    Args:
        federation: 集群联邦实例。
        actor: 操作用户实例。
        request_fingerprint: 请求参数规范化指纹。

    Returns:
        包含作用域类型、联邦 UUID、操作者与 TTL 的字典。
    """
    from src.apps.workers.task_queue import SCOPED_RESULT_TTL_FIELD

    return {
        "kind": "cluster_federation",
        "federation_uuid": str(federation.uuid),
        "actor_id": actor.id,
        "request_fingerprint": request_fingerprint,
        SCOPED_RESULT_TTL_FIELD: CACHE_TTL_WORKER_SCOPED_RESULT,
    }


def _execution_scope_matches(worker_result: dict, federation, actor) -> bool:
    """校验 Worker 任务结果是否属于指定联邦及当前用户范围。

    Args:
        worker_result: Worker 结果字典。
        federation: 目标集群联邦实例。
        actor: 当前请求用户实例。

    Returns:
        作用域匹配或用户为超级管理员时返回 ``True``。
    """
    from src.apps.core.authz.service import default_authorization_service as authz

    scope = worker_result.get("scope")
    if not isinstance(scope, dict):
        return False
    if scope.get("kind") != "cluster_federation":
        return False
    if str(scope.get("federation_uuid") or "") != str(federation.uuid):
        return False
    try:
        owner_id = int(scope.get("actor_id"))
    except (TypeError, ValueError):
        return False
    return owner_id == actor.id or authz.is_superuser(actor)


def _execution_request_matches(
    worker_result: dict,
    request_fingerprint: str,
) -> bool:
    """使用常量时间比较校验幂等重放请求的指纹是否一致。

    Args:
        worker_result: 已存在的 Worker 结果字典。
        request_fingerprint: 当前请求参数指纹。

    Returns:
        指纹一致时返回 ``True``。
    """
    scope = worker_result.get("scope")
    if not isinstance(scope, dict):
        return False
    stored_fingerprint = str(scope.get("request_fingerprint") or "")
    return bool(stored_fingerprint) and hmac.compare_digest(
        stored_fingerprint,
        request_fingerprint,
    )


class FederationListCreateAPIView(SerializerAPIView):
    """联邦列表与创建。"""

    permission_classes = [IsAuthenticated]
    request_serializer_classes = {"post": FederationCreateSerializer}
    response_serializer_classes = {
        "get": FederationListResponseSerializer,
        "post": FederationMessageResponseSerializer,
    }

    @extend_schema(responses=FederationListResponseSerializer)
    def get(self, request):
        """获取当前用户可见的集群联邦列表。

        Args:
            request: DRF 请求对象。

        Returns:
            包含联邦列表与总数的响应。
        """
        try:
            federations = FederationService.list_for_user(_request_actor(request))
        except (PermissionError, ValueError) as exc:
            return _service_error_response(exc)
        data = [FederationService.serialize(federation) for federation in federations]
        return Response({"code": 200, "data": {"federations": data, "total": len(data)}})

    @extend_schema(request=FederationCreateSerializer, responses=FederationMessageResponseSerializer)
    def post(self, request):
        """创建新的集群联邦。

        Args:
            request: DRF 请求对象。

        Returns:
            创建结果及新建联邦 UUID 响应。
        """
        spec = FederationMutationSpec.from_validated(request.validated_data)
        try:
            federation = FederationService.create(_request_actor(request), spec)
        except (FederationConflictError, PermissionError, ValueError) as exc:
            return _service_error_response(exc)
        return Response({
            "code": 200,
            "data": str(federation.uuid),
            "message": f"联邦 [{federation.name}] 创建成功",
        })


class FederationDetailAPIView(SerializerAPIView):
    """联邦详情、更新、删除。"""

    permission_classes = [IsAuthenticated]
    request_serializer_classes = {"put": FederationCreateSerializer}
    response_serializer_classes = {
        "get": FederationDetailResponseSerializer,
        "put": FederationMessageResponseSerializer,
        "delete": FederationMessageResponseSerializer,
    }

    @extend_schema(responses=FederationDetailResponseSerializer)
    def get(self, request, federation_uuid: str):
        """获取指定集群联邦详情。

        Args:
            request: DRF 请求对象。
            federation_uuid: 联邦 UUID 字符串。

        Returns:
            联邦详情响应。
        """
        try:
            federation = FederationService.get_for_user(_request_actor(request), federation_uuid)
        except (FederationNotFoundError, PermissionError, ValueError) as exc:
            return _service_error_response(exc)
        return Response({"code": 200, "data": FederationService.serialize(federation)})

    @extend_schema(request=FederationCreateSerializer, responses=FederationMessageResponseSerializer)
    def put(self, request, federation_uuid: str):
        """更新指定集群联邦配置与成员列表。

        Args:
            request: DRF 请求对象。
            federation_uuid: 联邦 UUID 字符串。

        Returns:
            更新结果响应。
        """
        spec = FederationMutationSpec.from_validated(request.validated_data)
        try:
            federation = FederationService.update(_request_actor(request), federation_uuid, spec)
        except (FederationNotFoundError, FederationConflictError, PermissionError, ValueError) as exc:
            return _service_error_response(exc)
        return Response({
            "code": 200,
            "data": str(federation.uuid),
            "message": f"联邦 [{federation.name}] 更新成功",
        })

    def delete(self, request, federation_uuid: str):
        """删除指定集群联邦。

        Args:
            request: DRF 请求对象。
            federation_uuid: 联邦 UUID 字符串。

        Returns:
            删除结果响应。
        """
        try:
            name = FederationService.delete(_request_actor(request), federation_uuid)
        except (FederationNotFoundError, PermissionError, ValueError) as exc:
            return _service_error_response(exc)
        return Response({"code": 200, "data": "", "message": f"联邦 [{name}] 已删除"})


class FederationExecuteAPIView(SerializerAPIView):
    """验证联邦与成员对象范围后异步提交执行。"""

    permission_classes = [IsAuthenticated]
    request_serializer_classes = {"post": FederationExecuteRequestSerializer}
    response_serializer_classes = {"post": FederationExecuteResponseSerializer}

    @extend_schema(request=FederationExecuteRequestSerializer, responses=FederationExecuteResponseSerializer)
    def post(self, request, federation_uuid: str):
        """经 Guard 校验与幂等占位后异步提交联邦执行任务。

        Args:
            request: DRF 请求对象。
            federation_uuid: 联邦 UUID 字符串。

        Returns:
            排队状态、待审批状态或幂等冲突响应。
        """
        from src.apps.group.commandExecution.services.execute_service import validate_strategy
        from src.apps.workers.task_queue import TaskQueue

        actor = _request_actor(request)
        try:
            federation = FederationService.get_for_user(
                actor,
                federation_uuid,
                permission="cluster.federation.execute",
            )
            strategy = validate_strategy(request.validated_data.get("strategy", {}))
        except (FederationNotFoundError, PermissionError, ValueError) as exc:
            return _service_error_response(exc)

        request_key = str(request.validated_data["idempotency_key"])
        binding = FederationExecutionBinding.from_validated(
            actor=actor,
            federation=federation,
            validated_data=request.validated_data,
            strategy=strategy,
        )
        request_fingerprint = binding.fingerprint()
        task_id = str(uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"tenon:federation:{federation.uuid}:{actor.id}:{request_key}",
        ))
        from src.apps.core.guard.contracts import (
            ActorKind,
            GuardActor,
            GuardIntent,
            Outcome,
            ScopeRef,
        )
        from src.apps.core.guard.services.entry import GuardEntry

        guard_result = GuardEntry().submit(
            GuardIntent(
                kind_id="cluster.federation.execute",
                payload={
                    "federation_uuid": str(federation.uuid),
                    "execution_id": task_id,
                    "user_id": actor.id,
                    "shell": binding.shell,
                    "base_path": binding.base_path,
                    "strategy": json.loads(binding.strategy_json),
                    "abort_on_failure": binding.abort_on_failure,
                    "group_ids": tuple(
                        federation.members.values_list("group_id", flat=True)
                    ),
                },
                scope=ScopeRef(kind="system", id="cluster_federation"),
            ),
            GuardActor(kind=ActorKind.USER, user_id=actor.id),
            idempotency_key=f"cluster-federation:{task_id}",
        )
        if guard_result.outcome is not Outcome.PASS:
            return Response(
                {
                    "code": 202,
                    "data": {
                        "status": "awaiting_guard",
                        "task_id": task_id,
                        "federation_uuid": str(federation.uuid),
                    },
                    "message": "联邦执行等待确认或审批后自动下发",
                },
                status=202,
            )
        scope = _execution_scope(federation, actor, request_fingerprint)
        queued_placeholder = {"status": "queued", "scope": scope}
        existing_result = TaskQueue.get_result(task_id)
        owns_reservation = False
        if existing_result is None:
            owns_reservation = TaskQueue.reserve_result(
                task_id,
                queued_placeholder,
                ttl=CACHE_TTL_WORKER_SCOPED_RESULT,
            )
            if not owns_reservation:
                # 另一请求在 get 与 reserve 之间赢得原子占位；读取赢家绑定后
                # 再决定复用或冲突，绝不能再次入队。
                existing_result = TaskQueue.get_result(task_id)
        if existing_result is not None:
            if not isinstance(existing_result, dict) or not _execution_scope_matches(
                existing_result, federation, actor
            ) or not _execution_request_matches(
                existing_result,
                request_fingerprint,
            ):
                return Response(
                    {"code": 409, "message": "执行幂等键与现有任务冲突"},
                    status=409,
                )
            current_payload = _execution_payload_from_result(
                federation,
                task_id,
                existing_result,
            )
            if current_payload is None:
                return Response(
                    {"code": 409, "message": "现有联邦执行状态不可恢复"},
                    status=409,
                )
            return Response({
                "code": 200,
                "data": current_payload,
                "message": "联邦执行已提交，请勿重复操作",
            })
        if not owns_reservation:
            return Response(
                {"code": 409, "message": "执行幂等状态暂不可恢复"},
                status=409,
            )
        try:
            TaskQueue.enqueue(
                queue="command_dispatch",
                task_type="cluster_federation.execute",
                task_id=task_id,
                idempotency_key=f"cluster-federation:{task_id}",
                payload={
                    "federation_uuid": str(federation.uuid),
                    "execution_id": task_id,
                    "user_id": actor.id,
                    "shell": binding.shell,
                    "base_path": binding.base_path,
                    "strategy": json.loads(binding.strategy_json),
                    "abort_on_failure": binding.abort_on_failure,
                },
            )
        except Exception:
            queued_result = TaskQueue.get_result(task_id)
            if queued_result == queued_placeholder:
                TaskQueue.delete_result(task_id)
            raise
        try:
            from src.apps.core.audit.actions import write_registered_audit

            write_registered_audit(
                action_id="cluster_federation.submitted",
                actor=actor,
                content=f"提交联邦 [{federation.name}] 执行",
                payload={
                    "federation_uuid": str(federation.uuid),
                    "task_id": task_id,
                    "idempotency_key": request_key,
                    "total_groups": federation.members.count(),
                },
            )
        except Exception as exc:
            # 审计基础设施异常不应把已成功入队的执行伪装为提交失败；Worker
            # 仍会记录成员与整体终态，同时保留可检索的告警证据。
            Log.warning(
                f"联邦提交审计写入失败 federation={federation.uuid} "
                f"task={task_id}: {exc}"
            )

        return Response({
            "code": 200,
            "data": {
                "task_id": task_id,
                "status": "queued",
                "federation_uuid": str(federation.uuid),
                "phase": "queued",
                "total_groups": federation.members.count(),
                "completed_groups": 0,
                "aborted_group": "",
                "abort_reason": "",
                "duration_ms": 0,
                "members": [],
            },
            "message": "联邦执行已提交",
        })


class FederationExecutionStatusAPIView(SerializerAPIView):
    """读取与联邦对象范围绑定的异步 Worker 执行结果。"""

    permission_classes = [IsAuthenticated]
    response_serializer_classes = {"get": FederationExecuteResponseSerializer}

    @extend_schema(responses=FederationExecuteResponseSerializer)
    def get(self, request, federation_uuid: str, task_id):
        """查询与联邦及操作者范围绑定的异步执行结果。

        Args:
            request: DRF 请求对象。
            federation_uuid: 联邦 UUID 字符串。
            task_id: 异步任务 UUID。

        Returns:
            执行状态或 404/403 错误响应。
        """
        from src.apps.workers.task_queue import TaskQueue

        actor = _request_actor(request)
        try:
            federation = FederationService.get_for_user(
                actor,
                federation_uuid,
                permission="cluster.federation.execute",
            )
        except (FederationNotFoundError, PermissionError, ValueError) as exc:
            return _service_error_response(exc)

        task_id_text = str(task_id)
        worker_result = TaskQueue.get_result(task_id_text)
        if not isinstance(worker_result, dict) or not _execution_scope_matches(
            worker_result, federation, actor
        ):
            return _service_error_response(FederationNotFoundError("联邦执行不存在"))
        payload = _execution_payload_from_result(federation, task_id_text, worker_result)
        if payload is None:
            return _service_error_response(FederationNotFoundError("联邦执行不存在"))
        return Response({"code": 200, "data": payload})


def _queued_execution_payload(federation, task_id: str) -> dict:
    """构造排队中联邦执行的默认响应负载。

    Args:
        federation: 集群联邦实例。
        task_id: 异步任务 ID。

    Returns:
        排队状态的响应负载字典。
    """
    return {
        "task_id": task_id,
        "status": "queued",
        "federation_uuid": str(federation.uuid),
        "phase": "queued",
        "total_groups": federation.members.count(),
        "completed_groups": 0,
        "aborted_group": "",
        "abort_reason": "",
        "duration_ms": 0,
        "members": [],
    }


def _execution_payload_from_result(federation, task_id: str, worker_result: dict) -> dict | None:
    """将 Worker 结果字典转换为联邦执行状态响应负载。

    Args:
        federation: 集群联邦实例。
        task_id: 异步任务 ID。
        worker_result: Worker 存储的执行结果字典。

    Returns:
        标准化响应负载字典；状态未知或数据非法时返回 ``None``。
    """
    status = str(worker_result.get("status") or "")
    if status == "queued":
        return _queued_execution_payload(federation, task_id)
    if status in {"running", "skipped"}:
        return {
            **_queued_execution_payload(federation, task_id),
            "status": "running",
            "phase": "running",
        }
    if status == "ok":
        result = worker_result.get("result") or {}
        if not isinstance(result, dict):
            return None
        if str(result.get("federation_uuid") or "") != str(federation.uuid):
            return None
        return {
            **result,
            "task_id": task_id,
            "status": str(result.get("phase") or "completed"),
        }
    if status in {"error", "discarded"}:
        return {
            **_queued_execution_payload(federation, task_id),
            "status": "failed",
            "phase": "failed",
            "abort_reason": str(
                worker_result.get("error")
                or worker_result.get("reason")
                or "联邦执行失败"
            ),
        }
    return None
