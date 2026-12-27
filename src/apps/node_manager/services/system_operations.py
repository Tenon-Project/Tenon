"""节点关机和重启的受控服务层。"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.group.group_task.models import Group_Task_Audit
from src.apps.node_manager.models import Node, Node_BaseInfo, NodeSystemOperation
from src.apps.node_manager.rpc import default_system_operation_rpc
from src.apps.node_manager.services.system_operation_hooks import (
    SystemOperationHookError,
    SystemOperationHookService,
)
from src.util.logger import Log


SYSTEM_OPERATION_ACTION = "node:system_operation"
SYSTEM_OPERATION_TIMEOUT_SECONDS = 10 * 60
SYSTEM_OPERATION_CAPABILITY = "node:system_operation"
SYSTEM_OPERATION_SAFE_FLAG = "system_operation"
RESERVATION_RELEASE_CLAIM_SECONDS = 60


class NodeSystemOperationError(Exception):
    """节点系统操作失败错误：携带错误码、错误信息与 HTTP 状态码。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """初始化错误。

        Args:
            code: 业务错误码。
            message: 错误信息。
            http_status: 返回给调用方的 HTTP 状态码。
        """
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


@dataclass(frozen=True)
class SubmitSystemOperation:
    """节点系统操作提交命令。"""

    node_uuid: str
    operation: str
    idempotency_key: str
    reason: str
    source: str = "api"


def operation_to_dict(operation: NodeSystemOperation) -> dict[str, object]:
    """把系统操作记录转换为 API 响应 dict。

    Args:
        operation: 系统操作记录。

    Returns:
        含操作 ID、状态、时间与错误信息的 dict。
    """
    return {
        "operation_id": str(operation.operation_id),
        "node_uuid": str(operation.node_id),
        "node_name": operation.node.name,
        "operation": operation.operation,
        "status": operation.status,
        "source": operation.source,
        "force": operation.force,
        "reason": operation.reason,
        "affected_task_count": operation.affected_task_count,
        "submitted_at": operation.submitted_at,
        "sent_at": operation.sent_at,
        "accepted_at": operation.accepted_at,
        "completed_at": operation.completed_at,
        "error_code": operation.error_code,
        "error_message": operation.error_message,
    }


class NodeSystemOperationService:
    """节点受控系统操作（重启/关机）的状态机与下发服务。"""

    @staticmethod
    def plugin_active_workloads(*, node_uuid: str) -> int:
        """查询节点上插件管理的活动工作负载数量（重启预检）。

        Args:
            node_uuid: 目标节点 UUID。

        Returns:
            活动工作负载数量。

        Raises:
            NodeSystemOperationError: 工作负载预检 Hook 调用失败。
        """
        try:
            return SystemOperationHookService.active_workloads(node_uuid=node_uuid, operation="reboot")
        except SystemOperationHookError as exc:
            raise NodeSystemOperationError("NODE_WORKLOAD_PRECHECK_FAILED", "节点工作负载预检失败", 409) from exc

    @staticmethod
    def submit(command: SubmitSystemOperation, *, actor) -> NodeSystemOperation:
        """提交节点系统操作：幂等检查、在线/能力/安全开关与运行任务校验。

        创建成功后执行插件工作负载保留并经 RPC 下发。

        Args:
            command: 提交命令（节点、操作、幂等键、原因、来源）。
            actor: 发起操作的用户。

        Returns:
            新建或复用的系统操作记录。

        Raises:
            NodeSystemOperationError: 来源或操作类型无效、幂等键冲突、节点不存在
                或离线、能力或安全开关未启用、已有活动操作、节点存在运行中任务。
        """
        now = timezone.now()
        if command.source not in {"api", "agent"}:
            raise NodeSystemOperationError("SYSTEM_OPERATION_SOURCE_INVALID", "节点系统操作来源无效")
        try:
            operation_kind = NodeSystemOperation.Operation(command.operation)
        except ValueError as exc:
            raise NodeSystemOperationError("SYSTEM_OPERATION_INVALID", "不支持的节点系统操作") from exc

        existing = NodeSystemOperation.objects.select_related("node").filter(
            node_id=command.node_uuid,
            requested_by=actor,
            idempotency_key=command.idempotency_key,
        ).first()
        if existing is not None:
            if existing.operation != operation_kind:
                raise NodeSystemOperationError("IDEMPOTENCY_KEY_CONFLICT", "幂等键已用于另一种节点操作", 409)
            if existing.status in {
                NodeSystemOperation.Status.FAILED,
                NodeSystemOperation.Status.TIMEOUT,
                NodeSystemOperation.Status.CANCELLED,
            }:
                raise NodeSystemOperationError(
                    existing.error_code or "SYSTEM_OPERATION_FAILED",
                    existing.error_message or "节点系统操作未完成",
                    409,
                )
            return existing

        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=command.node_uuid).first()
            if node is None:
                raise NodeSystemOperationError("NODE_NOT_FOUND", "节点不存在", 404)
            base_info = Node_BaseInfo.objects.select_for_update().filter(node=node).first()
            if base_info is None or not base_info.online:
                raise NodeSystemOperationError("NODE_OFFLINE", "节点当前离线，无法执行系统操作", 409)
            if (
                SYSTEM_OPERATION_CAPABILITY not in {str(item) for item in (node.capabilities or [])}
                or not bool((node.safe_flags or {}).get(SYSTEM_OPERATION_SAFE_FLAG, False))
            ):
                raise NodeSystemOperationError(
                    "SYSTEM_OPERATION_DISABLED",
                    "节点未声明受控系统操作能力或未启用该安全开关",
                    409,
                )

            same = NodeSystemOperation.objects.filter(
                node=node,
                requested_by=actor,
                idempotency_key=command.idempotency_key,
            ).first()
            if same is not None:
                if same.operation != operation_kind:
                    raise NodeSystemOperationError("IDEMPOTENCY_KEY_CONFLICT", "幂等键已用于另一种节点操作", 409)
                if same.status in {
                    NodeSystemOperation.Status.FAILED,
                    NodeSystemOperation.Status.TIMEOUT,
                    NodeSystemOperation.Status.CANCELLED,
                }:
                    raise NodeSystemOperationError(
                        same.error_code or "SYSTEM_OPERATION_FAILED",
                        same.error_message or "节点系统操作未完成",
                        409,
                    )
                return same

            active = NodeSystemOperation.objects.filter(
                node=node, status__in=NodeSystemOperation.ACTIVE_STATUSES,
            ).first()
            if active is not None:
                raise NodeSystemOperationError("SYSTEM_OPERATION_CONFLICT", "该节点已有未完成的系统操作", 409)

            running_tasks = Group_Task_Audit.objects.filter(
                node=node, status__in=("running", "starting", "stopping", "recovering"), end_time__isnull=True,
            ).count()
            if running_tasks:
                raise NodeSystemOperationError(
                    "NODE_HAS_RUNNING_TASKS",
                    f"节点存在 {running_tasks} 个运行中任务，不能执行{operation_kind.label}",
                    409,
                )
            try:
                operation = NodeSystemOperation.objects.create(
                    node=node,
                    operation=operation_kind,
                    idempotency_key=command.idempotency_key,
                    reason=command.reason,
                    requested_by=actor,
                    source=command.source,
                    affected_task_count=0,
                    dispatch_ready=False,
                    deadline_at=now + timedelta(seconds=SYSTEM_OPERATION_TIMEOUT_SECONDS),
                )
            except IntegrityError as exc:
                raise NodeSystemOperationError("SYSTEM_OPERATION_CONFLICT", "该节点已有未完成的系统操作", 409) from exc

            from src.apps.core.audit.publisher import default_audit_publisher
            operation_id = str(operation.operation_id)
            node_name = node.name
            actor_id = actor.id if actor else None
            submitted_at = operation.submitted_at.isoformat()
            source = operation.source
            force = operation.force
            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                actor_id,
                f"提交节点{operation_kind.label}",
                "节点系统操作",
                f"操作ID: {operation_id}; 节点: {node_name}({node.uuid}); 操作来源: {source.upper()}; "
                f"强制操作: {'是' if force else '否'}; 提交时间: {submitted_at}; "
                f"原因: {command.reason or '-'}; 受影响任务: 待插件保留预检",
                node=node,
            ))

        NodeSystemOperationService._reserve_and_dispatch(str(operation.operation_id))
        return NodeSystemOperation.objects.select_related("node").get(operation_id=operation.operation_id)

    @staticmethod
    def _release_plugin_reservation(operation: NodeSystemOperation) -> bool:
        """按认领顺序逐个释放操作的插件工作负载保留。

        Args:
            operation: 待释放的系统操作。

        Returns:
            是否已释放完成；仍被插件认领或释放失败时返回 False。
        """
        now = timezone.now()
        with transaction.atomic():
            operation = NodeSystemOperation.objects.select_for_update().filter(operation_id=operation.operation_id).first()
            if operation is None or not operation.reservation_release_pending:
                return True
            claimed_at = operation.reservation_release_claimed_at
            if (
                operation.reservation_release_claimed_plugin
                and claimed_at is not None
                and claimed_at >= now - timedelta(seconds=RESERVATION_RELEASE_CLAIM_SECONDS)
            ):
                return False
            participants = tuple(str(item) for item in (operation.reservation_participants or []))
            released = {str(item) for item in (operation.reservation_released_participants or [])}
            plugin_id = next((item for item in participants if item not in released), "")
            if not plugin_id:
                operation.reservation_release_pending = False
                operation.reservation_released_at = now
                operation.reservation_release_error = ""
                operation.reservation_release_claimed_plugin = ""
                operation.reservation_release_claimed_at = None
                operation.reservation_release_claim_token = ""
                operation.save(update_fields=[
                    "reservation_release_pending", "reservation_released_at", "reservation_release_error",
                    "reservation_release_claimed_plugin", "reservation_release_claimed_at", "reservation_release_claim_token",
                ])
                return True
            claim_token = uuid.uuid4().hex
            operation.reservation_release_claimed_plugin = plugin_id
            operation.reservation_release_claimed_at = now
            operation.reservation_release_claim_token = claim_token
            operation.save(update_fields=[
                "reservation_release_claimed_plugin", "reservation_release_claimed_at", "reservation_release_claim_token",
            ])
            operation_id = str(operation.operation_id)
            node_uuid = str(operation.node_id)
            operation_kind = str(operation.operation)

        try:
            SystemOperationHookService.release_node(
                operation_id=operation_id,
                node_uuid=node_uuid,
                operation=operation_kind,
                participant_ids=(plugin_id,),
            )
        except SystemOperationHookError as exc:
            NodeSystemOperation.objects.filter(
                operation_id=operation_id,
                reservation_release_claimed_plugin=plugin_id,
                reservation_release_claim_token=claim_token,
            ).update(
                reservation_release_error=str(exc)[:1024],
                reservation_release_claimed_plugin="",
                reservation_release_claimed_at=None,
                reservation_release_claim_token="",
            )
            return False
        with transaction.atomic():
            operation = NodeSystemOperation.objects.select_for_update().get(operation_id=operation_id)
            if (
                operation.reservation_release_claimed_plugin != plugin_id
                or operation.reservation_release_claim_token != claim_token
            ):
                return False
            released = {str(item) for item in (operation.reservation_released_participants or [])}
            released.add(plugin_id)
            participants = {str(item) for item in (operation.reservation_participants or [])}
            operation.reservation_released_participants = sorted(released)
            operation.reservation_release_claimed_plugin = ""
            operation.reservation_release_claimed_at = None
            operation.reservation_release_claim_token = ""
            operation.reservation_release_error = ""
            if participants.issubset(released):
                operation.reservation_release_pending = False
                operation.reservation_released_at = timezone.now()
            operation.save(update_fields=[
                "reservation_released_participants", "reservation_release_claimed_plugin",
                "reservation_release_claimed_at", "reservation_release_claim_token", "reservation_release_error",
                "reservation_release_pending", "reservation_released_at",
            ])
        return True

    @staticmethod
    def _record_reservation_participant(operation_id: str, plugin_id: str) -> None:
        """把已完成工作负载保留的插件记入参与者列表。

        Args:
            operation_id: 系统操作 ID。
            plugin_id: 完成保留的插件 ID。

        Raises:
            SystemOperationHookError: 操作已不再接受插件工作负载保留。
        """
        with transaction.atomic():
            operation = NodeSystemOperation.objects.select_for_update().filter(
                operation_id=operation_id,
                status=NodeSystemOperation.Status.PENDING,
                reservation_release_pending=True,
            ).first()
            if operation is None:
                raise SystemOperationHookError("节点系统操作已不再接受插件工作负载保留")
            participants = [str(item) for item in (operation.reservation_participants or [])]
            if plugin_id not in participants:
                participants.append(plugin_id)
                operation.reservation_participants = participants
                operation.save(update_fields=["reservation_participants"])

    @classmethod
    def _mark_reservation_failed(
        cls,
        operation_id: str,
        code: str,
        message: str,
        *,
        affected_task_count: int = 0,
    ) -> None:
        """把 PENDING 操作标记为失败并通知、写审计。

        Args:
            operation_id: 系统操作 ID。
            code: 错误码。
            message: 错误信息。
            affected_task_count: 受影响的运行任务数。
        """
        with transaction.atomic():
            operation = NodeSystemOperation.objects.select_for_update().filter(
                operation_id=operation_id,
                status=NodeSystemOperation.Status.PENDING,
            ).first()
            if operation is None:
                return
            operation.status = NodeSystemOperation.Status.FAILED
            operation.completed_at = timezone.now()
            operation.error_code = code
            operation.error_message = message[:1024]
            operation.affected_task_count = affected_task_count
            operation.save(update_fields=[
                "status", "completed_at", "error_code", "error_message", "affected_task_count",
            ])
        cls._notify(operation_id)
        cls._audit_terminal_result(operation_id)

    @classmethod
    def _reserve_and_dispatch(cls, operation_id: str) -> None:
        """对 PENDING 操作执行插件工作负载预检、保留并下发。

        Args:
            operation_id: 系统操作 ID。

        Raises:
            NodeSystemOperationError: 保留参与者 Hook 不完整、预检失败或节点存在
                插件管理的运行中任务。
        """
        operation = NodeSystemOperation.objects.select_related("node").filter(
            operation_id=operation_id,
            status=NodeSystemOperation.Status.PENDING,
        ).first()
        if operation is None:
            return
        planned_participants = tuple(str(item) for item in (operation.reservation_plan or []))
        if (
            not planned_participants
            and operation.reservation_release_pending
            and operation.reservation_participants
        ):
            planned_participants = tuple(str(item) for item in operation.reservation_participants)
            NodeSystemOperation.objects.filter(
                operation_id=operation_id,
                status=NodeSystemOperation.Status.PENDING,
            ).update(reservation_plan=list(planned_participants))
        if not planned_participants:
            try:
                planned_participants = SystemOperationHookService.reservation_participants()
            except SystemOperationHookError as exc:
                cls._mark_reservation_failed(operation_id, "NODE_WORKLOAD_PRECHECK_FAILED", "节点工作负载保护 Hook 不完整")
                raise NodeSystemOperationError("NODE_WORKLOAD_PRECHECK_FAILED", "节点工作负载预检失败", 409) from exc
            NodeSystemOperation.objects.filter(
                operation_id=operation_id,
                status=NodeSystemOperation.Status.PENDING,
            ).update(
                reservation_release_pending=True,
                reservation_release_error="",
                reservation_participants=[],
                reservation_plan=list(planned_participants),
            )
        else:
            NodeSystemOperation.objects.filter(
                operation_id=operation_id,
                status=NodeSystemOperation.Status.PENDING,
            ).update(reservation_release_pending=True, reservation_release_error="")
        operation.refresh_from_db()
        try:
            prechecked_workloads = SystemOperationHookService.precheck_node(
                node_uuid=str(operation.node_id),
                operation=str(operation.operation),
                participant_ids=planned_participants,
            )
        except SystemOperationHookError as exc:
            cls._release_plugin_reservation(operation)
            cls._mark_reservation_failed(operation_id, "NODE_WORKLOAD_PRECHECK_FAILED", "节点工作负载预检失败")
            raise NodeSystemOperationError("NODE_WORKLOAD_PRECHECK_FAILED", "节点工作负载预检失败", 409) from exc
        if prechecked_workloads:
            cls._release_plugin_reservation(operation)
            cls._mark_reservation_failed(
                operation_id,
                "NODE_HAS_RUNNING_TASKS",
                f"节点存在 {prechecked_workloads} 个插件管理的运行中任务，不能执行"
                f"{NodeSystemOperation.Operation(operation.operation).label}",
                affected_task_count=prechecked_workloads,
            )
            raise NodeSystemOperationError("NODE_HAS_RUNNING_TASKS", "节点存在插件管理的运行中任务", 409)
        try:
            active_workloads = SystemOperationHookService.reserve_node(
                operation_id=operation_id,
                node_uuid=str(operation.node_id),
                operation=str(operation.operation),
                participant_ids=planned_participants,
                on_reserved=lambda plugin_id: cls._record_reservation_participant(operation_id, plugin_id),
            )
        except SystemOperationHookError as exc:
            cls._release_plugin_reservation(operation)
            cls._mark_reservation_failed(operation_id, "NODE_WORKLOAD_PRECHECK_FAILED", "节点工作负载保留失败")
            raise NodeSystemOperationError("NODE_WORKLOAD_PRECHECK_FAILED", "节点工作负载预检失败", 409) from exc
        if active_workloads:
            cls._release_plugin_reservation(operation)
            cls._mark_reservation_failed(
                operation_id,
                "NODE_HAS_RUNNING_TASKS",
                f"节点存在 {active_workloads} 个插件管理的运行中任务，不能执行"
                f"{NodeSystemOperation.Operation(operation.operation).label}",
                affected_task_count=active_workloads,
            )
            raise NodeSystemOperationError("NODE_HAS_RUNNING_TASKS", "节点存在插件管理的运行中任务", 409)
        with transaction.atomic():
            locked = NodeSystemOperation.objects.select_for_update().filter(
                operation_id=operation_id,
                status=NodeSystemOperation.Status.PENDING,
            ).first()
            if locked is None:
                return
            locked.dispatch_ready = True
            locked.save(update_fields=["dispatch_ready"])
        cls.dispatch(operation_id)

    @staticmethod
    def _notify(operation_id: str) -> None:
        """操作状态变化后记录调试日志。"""
        operation = NodeSystemOperation.objects.select_related("node").filter(operation_id=operation_id).first()
        if operation is None:
            return
        Log.debug(f"[SystemOperation] 操作状态更新 op={operation_id} status={operation.status}")

    @staticmethod
    def _audit_terminal_result(operation_id: str) -> None:
        """为处于终态（成功/失败/超时/取消）的操作写审计日志。

        Args:
            operation_id: 系统操作 ID；不在终态时跳过。
        """
        operation = NodeSystemOperation.objects.select_related("node", "requested_by").filter(
            operation_id=operation_id,
            status__in=(
                NodeSystemOperation.Status.SUCCEEDED,
                NodeSystemOperation.Status.FAILED,
                NodeSystemOperation.Status.TIMEOUT,
                NodeSystemOperation.Status.CANCELLED,
            ),
        ).first()
        if operation is None:
            return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write_audit(
            operation.requested_by_id,
            f"节点{operation.operation}操作完成",
            "节点系统操作",
            f"操作ID: {operation.operation_id}; 节点: {operation.node.name}({operation.node_id}); "
            f"结果: {operation.status}; 错误码: {operation.error_code or '-'}; "
            f"错误: {operation.error_message or '-'}; 原因: {operation.reason or '-'}; "
            f"操作来源: {operation.source.upper()}; 强制操作: {'是' if operation.force else '否'}; "
            f"提交时间: {operation.submitted_at.isoformat()}; 下发时间: {operation.sent_at.isoformat() if operation.sent_at else '-'}; "
            f"完成时间: {operation.completed_at.isoformat() if operation.completed_at else '-'}; "
            f"受影响任务: {operation.affected_task_count}",
            node=operation.node,
        )

    @staticmethod
    def dispatch(operation_id: str) -> None:
        """把已就绪的操作经 RPC 下发到节点并标记为已下发。

        下发失败时把操作标记为失败并释放插件工作负载保留。

        Args:
            operation_id: 系统操作 ID。
        """
        with transaction.atomic():
            operation = NodeSystemOperation.objects.select_for_update().select_related("node").get(operation_id=operation_id)
            if operation.status != NodeSystemOperation.Status.PENDING or not operation.dispatch_ready:
                return
            operation.status = NodeSystemOperation.Status.SENT
            operation.sent_at = timezone.now()
            operation.save(update_fields=["status", "sent_at"])
            node_uuid = str(operation.node_id)
            request_id = str(operation.operation_id)
            operation_kind = operation.operation

        try:
            resp = default_system_operation_rpc.execute_power_operation(
                node_uuid,
                request_id=request_id,
                operation=operation_kind,
                actor_user_id=operation.requested_by_id,
            )
            if not getattr(resp, "accepted", True):
                raise RuntimeError(str(getattr(resp, "error", "") or "节点拒绝系统操作"))
        except Exception:
            NodeSystemOperation.objects.filter(
                operation_id=operation_id, status=NodeSystemOperation.Status.SENT,
            ).update(
                status=NodeSystemOperation.Status.FAILED,
                completed_at=timezone.now(),
                error_code="DISPATCH_FAILED",
                error_message="节点控制消息下发失败",
            )
            failed = NodeSystemOperation.objects.select_related("node").filter(operation_id=operation_id).first()
            if failed is not None:
                NodeSystemOperationService._release_plugin_reservation(failed)
        NodeSystemOperationService._notify(operation_id)
        NodeSystemOperationService._audit_terminal_result(operation_id)

    @staticmethod
    def handle_node_result(node_uuid: str, data: dict[str, object]) -> None:
        """处理节点上报的 accepted/executing/failed 状态并推进操作状态机。

        Args:
            node_uuid: 上报节点 UUID。
            data: 上报数据；须含 ``request_id`` 与 ``status``。
        """
        request_id = str(data.get("request_id") or "")
        status = str(data.get("status") or "")
        if not request_id or status not in {"accepted", "executing", "failed"}:
            return
        changed_operation_id = ""
        with transaction.atomic():
            operation = NodeSystemOperation.objects.select_for_update().filter(
                operation_id=request_id, node_id=node_uuid,
                status__in=NodeSystemOperation.ACTIVE_STATUSES,
            ).first()
            if operation is None:
                return
            now = timezone.now()
            if status == "accepted":
                if operation.status not in {
                    NodeSystemOperation.Status.SENT,
                }:
                    return
                operation.status = NodeSystemOperation.Status.ACCEPTED
                operation.accepted_at = now
                operation.save(update_fields=["status", "accepted_at"])
            elif status == "executing":
                if operation.status != NodeSystemOperation.Status.ACCEPTED:
                    return
                operation.status = NodeSystemOperation.Status.EXECUTING
                operation.save(update_fields=["status"])
            else:
                operation.status = NodeSystemOperation.Status.FAILED
                operation.completed_at = now
                operation.error_code = str(data.get("error_code") or "NODE_REJECTED")[:64]
                operation.error_message = str(data.get("error_message") or "节点拒绝执行系统操作")[:1024]
                operation.save(update_fields=["status", "completed_at", "error_code", "error_message"])
            changed_operation_id = str(operation.operation_id)
            release_operation = operation if status == "failed" else None
        if changed_operation_id:
            NodeSystemOperationService._notify(changed_operation_id)
            NodeSystemOperationService._audit_terminal_result(changed_operation_id)
            if release_operation is not None:
                NodeSystemOperationService._release_plugin_reservation(release_operation)

    @staticmethod
    def mark_node_offline(node_uuid: str) -> None:
        """节点离线时确认执行中的操作离线；关机操作离线即视为成功。

        重启操作保留离线确认时间，待节点重新上线后再判定结果。

        Args:
            node_uuid: 离线的节点 UUID。
        """
        changed_operation_ids: list[str] = []
        with transaction.atomic():
            operations = NodeSystemOperation.objects.select_for_update().filter(
                node_id=node_uuid, status=NodeSystemOperation.Status.EXECUTING,
            )
            now = timezone.now()
            for operation in operations:
                operation.offline_observed_at = now
                if operation.operation == NodeSystemOperation.Operation.SHUTDOWN:
                    operation.status = NodeSystemOperation.Status.SUCCEEDED
                    operation.completed_at = now
                    operation.save(update_fields=["offline_observed_at", "status", "completed_at"])
                else:
                    operation.save(update_fields=["offline_observed_at"])
                changed_operation_ids.append(str(operation.operation_id))
        for operation_id in changed_operation_ids:
            NodeSystemOperationService._notify(operation_id)
            NodeSystemOperationService._audit_terminal_result(operation_id)

    @staticmethod
    def mark_node_online(node_uuid: str) -> None:
        """节点上线时把离线期间完成的重启操作判定为成功，并释放关机保留。

        Args:
            node_uuid: 上线的节点 UUID。
        """
        changed_operation_id = ""
        release_operations: list[NodeSystemOperation] = []
        with transaction.atomic():
            operation = NodeSystemOperation.objects.select_for_update().filter(
                node_id=node_uuid,
                operation=NodeSystemOperation.Operation.REBOOT,
                status=NodeSystemOperation.Status.EXECUTING,
                offline_observed_at__isnull=False,
            ).first()
            if operation is not None:
                operation.status = NodeSystemOperation.Status.SUCCEEDED
                operation.completed_at = timezone.now()
                operation.save(update_fields=["status", "completed_at"])
                changed_operation_id = str(operation.operation_id)
                release_operations.append(operation)
            release_operations.extend(NodeSystemOperation.objects.select_for_update().filter(
                node_id=node_uuid,
                operation=NodeSystemOperation.Operation.SHUTDOWN,
                status=NodeSystemOperation.Status.SUCCEEDED,
                dispatch_ready=True,
                reservation_release_pending=True,
            ).order_by("completed_at"))
        if changed_operation_id:
            NodeSystemOperationService._notify(changed_operation_id)
            NodeSystemOperationService._audit_terminal_result(changed_operation_id)
        for release_operation in release_operations:
            NodeSystemOperationService._release_plugin_reservation(release_operation)

    @staticmethod
    def expire_overdue() -> int:
        """把超过截止时间的活动操作标记为超时并释放插件保留。

        Returns:
            被标记超时的操作数量。
        """
        now = timezone.now()
        with transaction.atomic():
            operations = list(NodeSystemOperation.objects.select_for_update().filter(
                status__in=NodeSystemOperation.ACTIVE_STATUSES,
                deadline_at__lt=now,
            ))
            operation_ids = [str(operation.operation_id) for operation in operations]
            for operation in operations:
                operation.status = NodeSystemOperation.Status.TIMEOUT
                operation.completed_at = now
                operation.error_code = "SYSTEM_OPERATION_TIMEOUT"
                operation.error_message = "节点系统操作在限定时间内未完成"
                operation.save(update_fields=["status", "completed_at", "error_code", "error_message"])
        count = len(operation_ids)
        for operation_id in operation_ids:
            NodeSystemOperationService._notify(str(operation_id))
            NodeSystemOperationService._audit_terminal_result(str(operation_id))
        for operation in operations:
            NodeSystemOperationService._release_plugin_reservation(operation)
        return count

    @staticmethod
    def recover_pending() -> int:
        """恢复服务重启前已持久化但尚未下发的操作。

        只恢复 ``PENDING``。``SENT`` 及之后的状态可能已到达 Agent，重放会违反
        受控电源操作的幂等语义，因此保留原请求 ID 并等待 ACK、断线确认或超时。
        """
        now = timezone.now()
        operations = list(NodeSystemOperation.objects.filter(
            status=NodeSystemOperation.Status.PENDING,
            deadline_at__gte=now,
        ).values_list("operation_id", "dispatch_ready"))
        for operation_id, dispatch_ready in operations:
            if dispatch_ready:
                NodeSystemOperationService.dispatch(str(operation_id))
                continue
            try:
                NodeSystemOperationService._reserve_and_dispatch(str(operation_id))
            except NodeSystemOperationError:
                continue
        return len(operations)

    @staticmethod
    def retry_reservation_releases() -> int:
        """重试终态操作中待释放的插件工作负载保留。

        已成功且操作类型为关机的记录跳过（节点已关机）。

        Returns:
            本轮重试释放的操作数量。
        """
        operations = list(NodeSystemOperation.objects.select_related("node").filter(
            reservation_release_pending=True,
            status__in=(
                NodeSystemOperation.Status.FAILED,
                NodeSystemOperation.Status.TIMEOUT,
                NodeSystemOperation.Status.SUCCEEDED,
                NodeSystemOperation.Status.CANCELLED,
            ),
        ))
        for operation in operations:
            if (
                operation.status == NodeSystemOperation.Status.SUCCEEDED
                and operation.operation == NodeSystemOperation.Operation.SHUTDOWN
            ):
                continue
            NodeSystemOperationService._release_plugin_reservation(operation)
        return len(operations)
