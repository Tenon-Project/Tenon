"""通用节点维护模式服务；训练等领域通过 Hook 接入，不共享私有模型。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re
import uuid

from django.db import IntegrityError, models, transaction
from django.utils import timezone

from src.apps.node_manager.models import Node, Node_BaseInfo, NodeMaintenanceWindow
from src.apps.node_manager.services.maintenance_hooks import MaintenanceHookService

HOOK_FAILURE_BLOCKING_CODES = frozenset({
    "DRAIN_REQUEST_FAILED",
    "DRAIN_STATUS_FAILED",
    "ENTERED_HOOK_FAILED",
    "EXIT_HOOK_FAILED",
})


class MaintenanceModeError(Exception):
    """维护模式的可预期业务错误，携带错误码、文案与建议 HTTP 状态。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """初始化错误码、文案与 HTTP 状态。"""
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


@dataclass(frozen=True)
class MaintenanceModeRequest:
    """进入维护模式的请求参数（节点、原因、幂等键、到期时间与任务策略）。"""

    node_uuid: str
    reason: str
    idempotency_key: str
    expires_at: datetime
    task_strategy: str = "block_only"


class NodeMaintenanceModeService:
    """节点维护窗口状态机：申请、审批、排空、进入、退出、延长与到期处理。"""

    @classmethod
    def enter_from_cluster(cls, command: MaintenanceModeRequest, *, actor, cluster_run_id: str) -> NodeMaintenanceWindow:
        """已通过集群审批后的内部入口；复用预检和排空 Hook，绝不额外修改领域工作负载。"""
        if command.task_strategy not in {"block_only", "wait", "drain", "pause"}:
            raise MaintenanceModeError("TASK_STRATEGY_INVALID", "维护任务处理策略非法")
        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=command.node_uuid).first()
            if node is None:
                raise MaintenanceModeError("NODE_NOT_FOUND", "节点不存在", 404)
            if not Node_BaseInfo.objects.filter(node=node, online=True).exists():
                raise MaintenanceModeError("NODE_OFFLINE", "节点当前离线，不能进入维护模式", 409)
            existing = NodeMaintenanceWindow.objects.filter(
                node=node, cluster_run_id=cluster_run_id,
                status__in=NodeMaintenanceWindow.ACTIVE_STATUSES,
            ).first()
            if existing is not None:
                return existing
            try:
                window = NodeMaintenanceWindow.objects.create(
                    node=node, requested_by=actor, cluster_run_id=cluster_run_id,
                    idempotency_key=command.idempotency_key, reason=command.reason,
                    task_strategy=command.task_strategy, status=NodeMaintenanceWindow.Status.PRECHECKING,
                    expires_at=command.expires_at,
                )
            except IntegrityError as exc:
                raise MaintenanceModeError("MAINTENANCE_CONFLICT", "节点已有未结束的维护窗口", 409) from exc
            transaction.on_commit(lambda: cls.process_approved(str(window.window_id)))
            return window

    @classmethod
    def enter(cls, command: MaintenanceModeRequest, *, actor) -> NodeMaintenanceWindow:
        """校验参数后创建维护窗口并提交审批；审批放行时直接进入预检。"""
        if command.task_strategy not in {"block_only", "wait", "drain", "pause"}:
            raise MaintenanceModeError("TASK_STRATEGY_INVALID", "维护任务处理策略非法")
        if command.expires_at <= timezone.now():
            raise MaintenanceModeError("MAINTENANCE_EXPIRY_INVALID", "维护结束时间必须在未来")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}", command.idempotency_key):
            raise MaintenanceModeError("IDEMPOTENCY_KEY_INVALID", "维护模式幂等键非法")
        if not 1 <= len(command.reason.strip()) <= 512:
            raise MaintenanceModeError("MAINTENANCE_REASON_INVALID", "维护原因长度非法")
        requested_duration_minutes = round((command.expires_at - timezone.now()).total_seconds() / 60)
        if not 1 <= requested_duration_minutes <= 10_080:
            raise MaintenanceModeError("MAINTENANCE_DURATION_INVALID", "维护时长必须在 1 到 10080 分钟之间")
        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=command.node_uuid).first()
            if node is None:
                raise MaintenanceModeError("NODE_NOT_FOUND", "节点不存在", 404)
            if not Node_BaseInfo.objects.filter(node=node, online=True).exists():
                raise MaintenanceModeError("NODE_OFFLINE", "节点当前离线，不能进入维护模式", 409)
            existing = NodeMaintenanceWindow.objects.filter(
                node=node, requested_by=actor, idempotency_key=command.idempotency_key,
            ).first()
            if existing is not None:
                if (
                    existing.reason != command.reason
                    or existing.task_strategy != command.task_strategy
                    or round((existing.expires_at - existing.requested_at).total_seconds() / 60) != requested_duration_minutes
                ):
                    raise MaintenanceModeError("IDEMPOTENCY_KEY_CONFLICT", "幂等键已用于不同的维护模式请求", 409)
                return existing
            try:
                window = NodeMaintenanceWindow.objects.create(
                    node=node, requested_by=actor, idempotency_key=command.idempotency_key,
                    reason=command.reason, task_strategy=command.task_strategy,
                    status=NodeMaintenanceWindow.Status.REQUESTED, expires_at=command.expires_at,
                )
            except IntegrityError as exc:
                raise MaintenanceModeError("MAINTENANCE_CONFLICT", "节点已有未结束的维护窗口", 409) from exc
            from src.apps.core.guard.contracts import (
                ActorKind,
                GuardActor,
                GuardIntent,
                Outcome,
                ScopeRef,
            )
            from src.apps.core.guard.services.entry import GuardEntry

            submit_result = GuardEntry().submit(
                GuardIntent(
                    kind_id="node.maintenance.enter",
                    payload={
                        "window_id": str(window.window_id),
                        "node_uuid": str(node.uuid),
                        "reason": command.reason,
                        "task_strategy": command.task_strategy,
                        "expires_at": command.expires_at.isoformat(),
                    },
                    scope=ScopeRef(kind="node", id=str(node.uuid)),
                ),
                GuardActor(kind=ActorKind.USER, user_id=actor.id),
                idempotency_key=f"node-maintenance:{window.window_id}",
            )
            if submit_result.outcome is Outcome.PASS:
                window.status = NodeMaintenanceWindow.Status.PRECHECKING
                window.save(update_fields=["status"])
                transaction.on_commit(
                    lambda wid=str(window.window_id): cls.process_approved(wid)
                )
            else:
                window.status = NodeMaintenanceWindow.Status.WAITING_APPROVAL
                window.approval_request_id = uuid.UUID(submit_result.guard_id)
                window.save(update_fields=["status", "approval_request_id"])
            transaction.on_commit(lambda: cls._audit(window, "requested"))
            return window

    @classmethod
    def resume_approved(cls, window_id: str, approval_request_id: str) -> NodeMaintenanceWindow:
        """审批通过后恢复等待中的窗口，进入预检阶段。"""
        with transaction.atomic():
            window = NodeMaintenanceWindow.objects.select_for_update().get(window_id=window_id)
            if window.status != NodeMaintenanceWindow.Status.WAITING_APPROVAL:
                return window
            if str(window.approval_request_id or "") != approval_request_id:
                raise MaintenanceModeError("APPROVAL_MISMATCH", "审批请求与维护窗口不匹配", 409)
            window.status = NodeMaintenanceWindow.Status.PRECHECKING
            window.save(update_fields=["status"])
            transaction.on_commit(lambda: cls.process_approved(str(window.window_id)))
            return window

    @classmethod
    def process_approved(cls, window_id: str) -> None:
        """审批后执行预检与排空 Hook；调用本身绝不置于数据库事务中。"""
        prechecks = MaintenanceHookService.execute(window_id=window_id, hook_name="node.maintenance.precheck")
        with transaction.atomic():
            window = NodeMaintenanceWindow.objects.select_for_update().get(window_id=window_id)
            if window.status != NodeMaintenanceWindow.Status.PRECHECKING:
                return
            if any(not item.ok for item in prechecks):
                window.status, window.error_code, window.error_message = "failed", "PRECHECK_FAILED", "维护预检 Hook 未通过"
                window.save(update_fields=["status", "error_code", "error_message"])
                transaction.on_commit(lambda: cls._audit(window, "precheck_failed"))
                return
            if window.task_strategy == "block_only":
                window.status, window.drain_status, window.started_at = "active", "not_required", timezone.now()
                window.save(update_fields=["status", "drain_status", "started_at"])
                transaction.on_commit(lambda: cls._entered(str(window.window_id)))
                return
            window.status, window.drain_status = "draining", "requested"
            window.save(update_fields=["status", "drain_status"])

        drain_requests = MaintenanceHookService.execute(window_id=window_id, hook_name="node.maintenance.drain.request")
        with transaction.atomic():
            window = NodeMaintenanceWindow.objects.select_for_update().get(window_id=window_id)
            if window.status != NodeMaintenanceWindow.Status.DRAINING:
                return
            if not drain_requests:
                window.drain_status = "no_adapter"
            elif any(not item.ok for item in drain_requests):
                window.status, window.error_code, window.error_message = "failed", "DRAIN_REQUEST_FAILED", "节点排空请求被拒绝"
            elif all(item.result.get("drained") is True for item in drain_requests):
                window.status, window.drain_status, window.started_at = "active", "drained", timezone.now()
            else:
                window.drain_status = "draining"
            window.save(update_fields=["status", "drain_status", "started_at", "error_code", "error_message"])
            transaction.on_commit(lambda: cls._entered(str(window.window_id)) if window.status == "active" else cls._audit(window, "drain_requested"))

    @classmethod
    def _entered(cls, window_id: str) -> None:
        """维护生效回调：执行 entered Hook，失败则把窗口收敛为失败。"""
        outcomes = MaintenanceHookService.execute(window_id=window_id, hook_name="node.maintenance.entered")
        with transaction.atomic():
            window = NodeMaintenanceWindow.objects.select_for_update().get(window_id=window_id)
            if window.status != NodeMaintenanceWindow.Status.ACTIVE:
                return
            if any(not item.ok for item in outcomes):
                window.status, window.error_code, window.error_message = "failed", "ENTERED_HOOK_FAILED", "进入维护 Hook 执行失败"
                window.save(update_fields=["status", "error_code", "error_message"])
            transaction.on_commit(lambda: cls._audit(window, "activated" if window.status == "active" else "entered_failed"))

    @classmethod
    def advance_draining(cls, *, limit: int = 100) -> int:
        """由调度器恢复排空进度；仅明确排空完成后才允许进入维护模式。"""
        if not 1 <= limit <= 500:
            raise ValueError("排空推进批次大小非法")
        window_ids = list(NodeMaintenanceWindow.objects.filter(
            status=NodeMaintenanceWindow.Status.DRAINING,
            expires_at__gt=timezone.now(),
        ).order_by("requested_at").values_list("window_id", flat=True)[:limit])
        advanced = 0
        for window_id in window_ids:
            outcomes = MaintenanceHookService.execute(
                window_id=str(window_id), hook_name="node.maintenance.drain.status",
            )
            with transaction.atomic():
                window = NodeMaintenanceWindow.objects.select_for_update().filter(
                    window_id=window_id, status=NodeMaintenanceWindow.Status.DRAINING,
                ).first()
                if window is None:
                    continue
                if any(not item.ok for item in outcomes):
                    window.status = NodeMaintenanceWindow.Status.FAILED
                    window.error_code = "DRAIN_STATUS_FAILED"
                    window.error_message = "节点排空状态检查失败"
                    window.save(update_fields=["status", "error_code", "error_message"])
                    transaction.on_commit(lambda _window=window: cls._audit(_window, "drain_status_failed"))
                    advanced += 1
                    continue
                if outcomes and all(item.result.get("drained") is True for item in outcomes):
                    window.status = NodeMaintenanceWindow.Status.ACTIVE
                    window.drain_status = "drained"
                    window.started_at = timezone.now()
                    window.save(update_fields=["status", "drain_status", "started_at"])
                    transaction.on_commit(lambda _window_id=str(window.window_id): cls._entered(_window_id))
                    advanced += 1
                elif outcomes:
                    if window.drain_status != "draining":
                        window.drain_status = "draining"
                        window.save(update_fields=["drain_status"])
                    transaction.on_commit(lambda _window=window: cls._audit(_window, "drain_pending"))
        return advanced

    @classmethod
    def exit(cls, window_id: str) -> NodeMaintenanceWindow:
        """申请退出维护窗口（活跃、排空、已过期或可恢复 Hook 失败时允许）。"""
        with transaction.atomic():
            window = NodeMaintenanceWindow.objects.select_for_update().get(window_id=window_id)
            recoverable_hook_failure = (
                window.status == NodeMaintenanceWindow.Status.FAILED
                and window.error_code in HOOK_FAILURE_BLOCKING_CODES
            )
            if window.status not in {NodeMaintenanceWindow.Status.ACTIVE, NodeMaintenanceWindow.Status.DRAINING, NodeMaintenanceWindow.Status.EXPIRED} and not recoverable_hook_failure:
                raise MaintenanceModeError("MAINTENANCE_EXIT_NOT_ALLOWED", "当前维护窗口不能退出", 409)
            window.status = NodeMaintenanceWindow.Status.EXITING
            window.save(update_fields=["status"])
            transaction.on_commit(lambda: cls.process_exit(str(window.window_id)))
            return window

    @classmethod
    def extend(cls, window_id: str, expires_at: datetime) -> NodeMaintenanceWindow:
        """延长维护窗口到期时间；已过期窗口恢复为对应运行状态。"""
        if expires_at <= timezone.now():
            raise MaintenanceModeError("MAINTENANCE_EXPIRY_INVALID", "维护结束时间必须在未来")
        with transaction.atomic():
            window = NodeMaintenanceWindow.objects.select_for_update().get(window_id=window_id)
            if window.status not in (*NodeMaintenanceWindow.ACTIVE_STATUSES, NodeMaintenanceWindow.Status.EXPIRED):
                raise MaintenanceModeError("MAINTENANCE_EXTEND_NOT_ALLOWED", "当前维护窗口不能延长", 409)
            window.expires_at = expires_at
            if window.status == NodeMaintenanceWindow.Status.EXPIRED:
                window.status = NodeMaintenanceWindow.Status.DRAINING if window.drain_status in {"requested", "draining", "no_adapter"} else NodeMaintenanceWindow.Status.ACTIVE
                window.error_code, window.error_message = "", ""
            window.save(update_fields=["expires_at", "status", "error_code", "error_message"])
            transaction.on_commit(lambda: cls._audit(window, "extended"))
            return window

    @classmethod
    def process_exit(cls, window_id: str) -> None:
        """执行退出 Hook（exiting → exited），完成后收敛窗口为已完成或失败。"""
        exiting = MaintenanceHookService.execute(window_id=window_id, hook_name="node.maintenance.exiting")
        exited = MaintenanceHookService.execute(window_id=window_id, hook_name="node.maintenance.exited") if all(item.ok for item in exiting) else ()
        with transaction.atomic():
            window = NodeMaintenanceWindow.objects.select_for_update().get(window_id=window_id)
            if window.status != NodeMaintenanceWindow.Status.EXITING:
                return
            if any(not item.ok for item in (*exiting, *exited)):
                window.status, window.error_code, window.error_message = "failed", "EXIT_HOOK_FAILED", "维护退出 Hook 执行失败"
            else:
                window.status, window.completed_at = "completed", timezone.now()
            window.save(update_fields=["status", "completed_at", "error_code", "error_message"])
            transaction.on_commit(lambda: cls._audit(window, "completed" if window.status == "completed" else "exit_failed"))

    @classmethod
    def expire_due(cls) -> int:
        """到期前留档关联任务、排空与健康状态，绝不自动退出或恢复工作负载。

        到期且仍在等待审批的窗口并行收敛为已取消：审批事件不会再到达，
        继续阻止新任务没有意义（与审批过期语义等价）。
        """
        now = timezone.now()
        candidate_ids = list(NodeMaintenanceWindow.objects.filter(
            status__in=(NodeMaintenanceWindow.Status.DRAINING, NodeMaintenanceWindow.Status.ACTIVE),
            expires_at__lte=now,
        ).values_list("window_id", flat=True))
        waiting_ids = list(NodeMaintenanceWindow.objects.filter(
            status=NodeMaintenanceWindow.Status.WAITING_APPROVAL,
            expires_at__lte=now,
        ).values_list("window_id", flat=True))
        changed = 0
        for window_id in candidate_ids:
            # drain.status 由领域适配器报告关联任务/排空事实；核心只保存受限摘要，
            # 不读取训练等领域的私有模型。
            MaintenanceHookService.execute(window_id=str(window_id), hook_name="node.maintenance.drain.status")
            MaintenanceHookService.execute(window_id=str(window_id), hook_name="node.maintenance.health.check")
            with transaction.atomic():
                window = NodeMaintenanceWindow.objects.select_for_update().filter(
                    window_id=window_id,
                    status__in=(NodeMaintenanceWindow.Status.DRAINING, NodeMaintenanceWindow.Status.ACTIVE),
                ).first()
                if window is None:
                    continue
                window.status = NodeMaintenanceWindow.Status.EXPIRED
                window.error_code = "MAINTENANCE_EXPIRED"
                window.error_message = "维护窗口已过期；关联任务、排空和健康检查结果已留档，等待人工确认退出或延长"
                window.save(update_fields=["status", "error_code", "error_message"])
                changed += 1
                transaction.on_commit(lambda _window=window: cls._audit(_window, "expired"))
        for window_id in waiting_ids:
            if cls.on_approval_denied(window_id, reason="expired") is not None:
                changed += 1
        return changed

    @classmethod
    def on_approval_denied(cls, window_id: str, reason: str = "rejected") -> NodeMaintenanceWindow | None:
        """审批被拒绝 / 审批请求到期时，把卡在等待审批的窗口收敛为已取消。

        等待审批属于 ``ACTIVE_STATUSES``，会阻止节点新任务；审批终止后若
        不离开该状态，节点会被无限期阻断（最长可达维护时长上限 7 天）。
        幂等：仅当窗口仍处于等待审批时收敛，其余状态（已批准恢复执行、
        已被人工退出/延长处理等）返回 ``None`` 交由各自主流程。
        """
        if reason not in {"rejected", "expired"}:
            reason = "rejected"
        reason_meta = {
            "rejected": ("APPROVAL_REJECTED", "审批被拒绝，维护窗口已自动取消；如需继续维护请重新发起审批"),
            "expired": ("APPROVAL_EXPIRED", "审批请求已过期，维护窗口已自动取消；如需继续维护请重新发起审批"),
        }[reason]
        error_code, error_message = reason_meta
        with transaction.atomic():
            window = NodeMaintenanceWindow.objects.select_for_update().filter(
                window_id=window_id,
                status=NodeMaintenanceWindow.Status.WAITING_APPROVAL,
            ).first()
            if window is None:
                return None
            window.status = NodeMaintenanceWindow.Status.CANCELLED
            window.error_code = error_code
            window.error_message = error_message
            window.completed_at = timezone.now()
            window.save(update_fields=["status", "error_code", "error_message", "completed_at"])
            transaction.on_commit(lambda _window=window: cls._audit(_window, "cancelled"))
            return window

    # 等待审批收敛由两条链路共同保证：
    # 审批侧 —— ``reject`` / ``expire_stale_requests`` 触发 on_approval_denied
    # （审批有效期约 24h，先到先收敛，远早于维护窗口期限）；
    # 窗口侧 —— ``expire_due`` 在窗口自身 expires_at 到期时兜底收敛。
    # 故无需额外的独立周期清扫：两次兜底已覆盖「审批行被删除」等状态分裂
    # 例外，且不会误取消真正仍在审批中的请求。

    @staticmethod
    def is_node_schedulable(node_uuid: str) -> bool:
        """判断节点当前是否允许调度新任务（无阻断型维护窗口即为 True）。"""
        return not NodeMaintenanceWindow.objects.filter(
            node_id=node_uuid,
            block_new_tasks=True,
        ).filter(
            models.Q(status__in=(*NodeMaintenanceWindow.ACTIVE_STATUSES, NodeMaintenanceWindow.Status.EXPIRED))
            | models.Q(status=NodeMaintenanceWindow.Status.FAILED, error_code__in=HOOK_FAILURE_BLOCKING_CODES),
        ).exists()

    @staticmethod
    def _audit(window: NodeMaintenanceWindow, phase: str) -> None:
        """写入维护窗口生命周期阶段的审计记录（按幂等键去重）。"""
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(
            action_id="node_manager.maintenance_window",
            actor=window.requested_by_id,
            node=window.node,
            target_type="node_maintenance_window",
            target_id=str(window.window_id),
            related_node_uuid=str(window.node_id),
            content=f"节点维护模式 {phase}: {window.reason}",
            payload={"status": window.status, "task_strategy": window.task_strategy},
            idempotency_key=f"node-maintenance-window:{window.window_id}:{phase}",
        )
