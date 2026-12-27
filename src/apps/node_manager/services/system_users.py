"""Panel 侧受管系统用户操作编排。

职责边界：视图只做 serializer/permission/service/response；本模块负责
幂等键、状态机、经 ``NodeCommandBus`` 派发、审计与通知。

**查询不阻塞 HTTP 请求**：``PendingResultStore`` 的 Future 必须在运行中的
事件循环里创建，而 node_manager 的视图是同步的，所以查询也走「落库 +
节点回执推进」的同一条状态机路径。前端按 ``operation_id`` 拉结果，
与磁盘操作（``NodeStorageOperation``）的交互方式保持一致。
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.node_manager.models import Node, Node_BaseInfo, NodeSystemUserOperation
from src.apps.node_manager.rpc import default_system_management_rpc

SYSTEM_USER_QUERY_ACTION = "node:system_user_query"
SYSTEM_USER_MANAGE_ACTION = "node:system_user_manage"
#: 写操作在节点上要跑 useradd/usermod/userdel，留足时间但必须有上限。
TIMEOUT_SECONDS = 5 * 60
#: 查询涉及 passwd 读取与可选 du 计量。
QUERY_TIMEOUT_SECONDS = 60
#: 结果允许回传的字段闭集；节点回执里的其余字段一律丢弃。
_RESULT_KEYS = frozenset({
    "request_id", "ok", "operation", "target", "detail", "results",
    "users", "total", "page", "page_size", "quota_mode", "usage_scanned_at",
    "error_code", "message", "duration_ms",
})
#: 允许的管理子操作（与节点侧闭集一致）。
_MANAGE_OPERATIONS = frozenset({"create", "update", "delete", "cleanup"})


class SystemUserError(Exception):
    """可安全返回给前端的受管用户错误。"""

    def __init__(self, code: str, message: str, http_status: int = 400) -> None:
        """保存机器可读错误码、提示消息与 HTTP 状态码。"""
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


@dataclass(frozen=True)
class ManageRequest:
    """一次管理操作的冻结输入。"""

    node_uuid: str
    operation: str
    spec: dict[str, object]
    target: str
    idempotency_key: str


def _request_id(node_uuid: str, actor_id: int, idempotency_key: str, kind: str) -> str:
    """由幂等键派生稳定 request_id。

    同一幂等键重放必须命中同一 request_id：换 id 会让重放变成第二次真实
    执行，也可能把节点回执对到一条不存在的操作上。
    """
    return str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"node-system-user:{node_uuid}:{actor_id}:{kind}:{idempotency_key}",
    ))


def _node_or_error(node_uuid: str) -> Node:
    """读取节点；不存在视为上游错误。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise SystemUserError("node_not_found", "节点不存在", 404)
    return node


def _sanitize_result(data: dict[str, object]) -> dict[str, object]:
    """只保留受控字段，原始错误摘要不外泄。"""
    return {key: value for key, value in data.items() if key in _RESULT_KEYS}


class SystemUserService:
    """受管用户查询与管理的编排入口。"""

    @staticmethod
    def submit_manage(request: ManageRequest, *, actor) -> NodeSystemUserOperation:
        """创建并派发一次管理操作；幂等键重复时返回既有操作。"""
        if request.operation not in _MANAGE_OPERATIONS:
            raise SystemUserError("invalid_parameter", "operation 非法")
        node = _node_or_error(request.node_uuid)
        request_id = _request_id(node.uuid, actor.pk, request.idempotency_key, request.operation)
        try:
            with transaction.atomic():
                operation = NodeSystemUserOperation.objects.create(
                    operation_id=request_id,
                    node=node,
                    requested_by=actor,
                    idempotency_key=request.idempotency_key,
                    operation=request.operation,
                    target=request.target,
                    request_payload={"spec": dict(request.spec)},
                    status=NodeSystemUserOperation.Status.PENDING,
                    deadline_at=timezone.now() + timezone.timedelta(seconds=TIMEOUT_SECONDS),
                )
        except IntegrityError:
            existing = NodeSystemUserOperation.objects.filter(
                node=node,
                requested_by=actor,
                idempotency_key=request.idempotency_key,
            ).first()
            if existing is None:
                raise SystemUserError("conflict", "同一幂等键的操作状态异常", 409)
            if existing.operation != request.operation or existing.target != request.target or existing.request_payload != {"spec": dict(request.spec)}:
                raise SystemUserError("conflict", "同一幂等键不能用于不同的系统用户操作", 409)
            return existing
        SystemUserService.dispatch(str(operation.operation_id))
        return NodeSystemUserOperation.objects.get(operation_id=operation.operation_id)

    @staticmethod
    def submit_query(
        node_uuid: str,
        *,
        filters: dict[str, object],
        idempotency_key: str,
        actor,
    ) -> NodeSystemUserOperation:
        """派发一次只读查询并落一条操作记录供前端轮询。"""
        node = _node_or_error(node_uuid)
        request_id = _request_id(node.uuid, actor.pk, idempotency_key, "query")
        try:
            with transaction.atomic():
                operation = NodeSystemUserOperation.objects.create(
                    operation_id=request_id,
                    node=node,
                    requested_by=actor,
                    idempotency_key=idempotency_key,
                    operation="query",
                    target="",
                    request_payload={"spec": dict(filters)},
                    status=NodeSystemUserOperation.Status.PENDING,
                    deadline_at=timezone.now() + timezone.timedelta(seconds=QUERY_TIMEOUT_SECONDS),
                )
        except IntegrityError:
            existing = NodeSystemUserOperation.objects.filter(
                node=node, requested_by=actor, idempotency_key=idempotency_key,
            ).first()
            if existing is None:
                raise SystemUserError("conflict", "同一幂等键的查询状态异常", 409)
            if existing.operation != "query" or existing.request_payload != {"spec": dict(filters)}:
                raise SystemUserError("conflict", "同一幂等键不能用于不同的系统用户查询", 409)
            return existing
        SystemUserService.dispatch(str(operation.operation_id))
        return NodeSystemUserOperation.objects.get(operation_id=operation.operation_id)

    @staticmethod
    def dispatch(operation_id: str) -> None:
        """把待下发操作发往节点；失败时置 failed 而不是留在 pending。"""
        with transaction.atomic():
            operation = (
                NodeSystemUserOperation.objects
                .select_for_update()
                .select_related("node")
                .filter(operation_id=operation_id)
                .first()
            )
            if operation is None or operation.status != NodeSystemUserOperation.Status.PENDING:
                return
            if not Node_BaseInfo.objects.filter(node_id=operation.node_id, online=True).exists():
                operation.status = NodeSystemUserOperation.Status.FAILED
                operation.completed_at = timezone.now()
                operation.error_code = "node_offline"
                operation.error_message = "节点当前离线"
                operation.save(update_fields=["status", "completed_at", "error_code", "error_message"])
                transaction.on_commit(lambda: SystemUserService._audit(operation, ok=False))
                return
            operation.status = NodeSystemUserOperation.Status.SENT
            operation.sent_at = timezone.now()
            operation.save(update_fields=["status", "sent_at"])
            spec = dict(operation.request_payload.get("spec") or {})
            node_uuid = str(operation.node_id)
            if operation.operation == "query":
                payload: dict[str, object] = {"request_id": str(operation.operation_id), **spec}
                action = SYSTEM_USER_QUERY_ACTION
                # 查询 payload 的键集合必须与节点 UserQuery.from_data 的闭集一致。
                unknown = set(payload) - {"request_id", "source", "tags", "statuses", "include_usage", "page", "pageSize"}
                if unknown:
                    raise SystemUserError("invalid_parameter", f"查询载荷含未知字段: {sorted(unknown)}")
            else:
                payload = {
                    "request_id": str(operation.operation_id),
                    "operation": operation.operation,
                    operation.operation: spec,
                }
                action = SYSTEM_USER_MANAGE_ACTION
        try:
            if operation.operation == "query":
                res = default_system_management_rpc.query_system_users(
                    node_uuid,
                    payload,
                    actor_user_id=operation.requested_by_id,
                )
            else:
                res = default_system_management_rpc.manage_system_user(
                    node_uuid,
                    payload,
                    actor_user_id=operation.requested_by_id,
                )
            SystemUserService.handle_result(node_uuid, res)
        except GatewayRpcError as exc:
            err_code = "node_backpressure" if exc.code == "NODE_BACKPRESSURE_LIMIT_EXCEEDED" else "node_offline"
            err_msg = "节点请求繁忙，请稍后重试" if err_code == "node_backpressure" else (exc.message or "节点控制消息下发失败")
            NodeSystemUserOperation.objects.filter(
                operation_id=operation_id,
                status=NodeSystemUserOperation.Status.SENT,
            ).update(
                status=NodeSystemUserOperation.Status.FAILED,
                completed_at=timezone.now(),
                error_code=err_code,
                error_message=err_msg[:1024],
            )
        except Exception:  # noqa: BLE001 - 下发失败必须落成终态，不能等超时
            NodeSystemUserOperation.objects.filter(
                operation_id=operation_id,
                status=NodeSystemUserOperation.Status.SENT,
            ).update(
                status=NodeSystemUserOperation.Status.FAILED,
                completed_at=timezone.now(),
                error_code="node_offline",
                error_message="节点控制消息下发失败",
            )

    @staticmethod
    def handle_result(node_uuid: str, data: dict[str, object]) -> None:
        """接收节点回执并推进状态机。"""
        request_id = str(data.get("request_id") or "")
        if not request_id:
            return
        result = _sanitize_result(data)
        ok = data.get("ok") is True
        with transaction.atomic():
            operation = (
                NodeSystemUserOperation.objects
                .select_for_update()
                .filter(operation_id=request_id, node_id=node_uuid)
                .first()
            )
            if operation is None:
                return
            if operation.status not in NodeSystemUserOperation.ACTIVE_STATUSES:
                # 迟到回执：超时后节点才回，不能把终态改回 succeeded。
                return
            operation.result = result
            operation.completed_at = timezone.now()
            operation.status = (
                NodeSystemUserOperation.Status.SUCCEEDED if ok
                else NodeSystemUserOperation.Status.FAILED
            )
            operation.error_code = str(data.get("error_code") or "")[:64]
            operation.error_message = str(data.get("message") or "")[:1024]
            operation.save(update_fields=[
                "result", "completed_at", "status", "error_code", "error_message",
            ])
        SystemUserService._audit(operation, ok=ok)

    @staticmethod
    def expire_overdue() -> int:
        """把超过 deadline 的活跃操作置为超时。"""
        now = timezone.now()
        overdue_ids: list[str] = []
        with transaction.atomic():
            overdue = NodeSystemUserOperation.objects.select_for_update().filter(
                status__in=NodeSystemUserOperation.ACTIVE_STATUSES,
                deadline_at__lt=now,
            )
            for operation in overdue:
                operation.status = NodeSystemUserOperation.Status.TIMEOUT
                operation.completed_at = now
                operation.error_code = "operation_timeout"
                operation.error_message = "节点在限定时间内未返回系统用户操作结果"
                operation.save(update_fields=[
                    "status", "completed_at", "error_code", "error_message",
                ])
                overdue_ids.append(str(operation.operation_id))
        for operation_id in overdue_ids:
            operation = NodeSystemUserOperation.objects.filter(operation_id=operation_id).first()
            if operation is not None:
                SystemUserService._audit(operation, ok=False)
        return len(overdue_ids)

    @staticmethod
    def get_operation(node_uuid: str, operation_id: str) -> NodeSystemUserOperation:
        """读取单个操作；不存在或不属于该节点时抛 404。"""
        operation = NodeSystemUserOperation.objects.filter(
            operation_id=operation_id, node_id=node_uuid,
        ).first()
        if operation is None:
            raise SystemUserError("not_found", "操作不存在", 404)
        return operation

    @staticmethod
    def list_operations(
        node_uuid: str,
        *,
        limit: int = 50,
    ) -> list[NodeSystemUserOperation]:
        """列出该节点最近的系统用户操作。"""
        return list(
            NodeSystemUserOperation.objects
            .filter(node_id=node_uuid)
            .order_by("-submitted_at")[:max(1, min(limit, 200))]
        )

    @staticmethod
    def operation_to_dict(operation: NodeSystemUserOperation) -> dict[str, object]:
        """序列化操作记录供 API 返回。"""
        return {
            "operation_id": str(operation.operation_id),
            "node_uuid": str(operation.node_id),
            "operation": operation.operation,
            "target": operation.target,
            "status": operation.status,
            "result": operation.result,
            "error_code": operation.error_code,
            "error_message": operation.error_message,
            "submitted_at": operation.submitted_at,
            "sent_at": operation.sent_at,
            "completed_at": operation.completed_at,
        }

    @staticmethod
    def _audit(operation: NodeSystemUserOperation, *, ok: bool) -> None:
        """写审计；审计失败只降级告警，不影响操作结果。"""
        action_id = (
            "node_manager.system_user_query"
            if operation.operation == "query"
            else "node_manager.system_user_manage"
        )
        default_audit_publisher.write(
            action_id=action_id,
            actor=operation.requested_by,
            node=operation.node,
            target_type="node_system_user",
            target_id=operation.target or str(operation.operation_id),
            related_node_uuid=str(operation.node_id),
            content=f"节点系统用户操作 {operation.operation}",
            payload={
                "operation": operation.operation,
                "target": operation.target,
                "ok": ok,
                "error_code": operation.error_code,
            },
            idempotency_key=f"node-system-user-op:{operation.operation_id}",
        )


__all__ = [
    "ManageRequest",
    "SystemUserError",
    "SystemUserService",
    "SYSTEM_USER_MANAGE_ACTION",
    "SYSTEM_USER_QUERY_ACTION",
    "TIMEOUT_SECONDS",
]
