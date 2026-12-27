"""Runtime Host 强制释放恢复：对离线 Host 发起隔离与审批，审批通过后释放租约与容量。"""
from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta

from django.db import transaction
from django.utils import timezone

from .models import (
    RuntimeHostStatus,
    RuntimeLeaseState,
    RuntimePlacement,
    RuntimeHost,
    RuntimeHostRecoveryOperation,
    RuntimeLease,
)
from .services import RuntimeLeaseService


_IDEMPOTENCY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$")
_EVIDENCE_FIELDS = {
    "network_isolated",
    "storage_fenced",
    "power_state_verified",
    "certificate_revocation_requested",
    "evidence_reference",
}


class RuntimeHostRecoveryService:
    """Runtime Host 强制释放恢复服务：离线 Host 的隔离、审批与租约/容量释放。"""

    def __init__(
        self,
        *,
        gateway_client,
        create_approval: Callable[[dict[str, object]], object] | None = None,
        resolve_approval: Callable[[str], object] | None = None,
        clock: Callable[[], datetime] = timezone.now,
        minimum_offline_seconds: int = 600,
    ) -> None:
        """初始化恢复服务，注入 Gateway 客户端、审批回调、时钟与最小离线时长。

        Args:
            gateway_client: Gateway 管理客户端，用于隔离 Host 实例。
            create_approval: 审批请求创建回调，缺省走 Guard 提交。
            resolve_approval: 审批结果解析回调，缺省读 Guard 记录。
            clock: 当前时间工厂，默认 timezone.now。
            minimum_offline_seconds: 强制释放要求的最小离线秒数（180-86400）。

        Raises:
            ValueError: minimum_offline_seconds 不在合法区间。
        """
        if (
            isinstance(minimum_offline_seconds, bool)
            or not isinstance(minimum_offline_seconds, int)
            or not 180 <= minimum_offline_seconds <= 86400
        ):
            raise ValueError("minimum_offline_seconds is invalid")
        self._gateway = gateway_client
        self._create_approval = create_approval or self._default_create_approval
        self._resolve_approval = resolve_approval or self._default_resolve_approval
        self._clock = clock
        self._minimum_offline_seconds = minimum_offline_seconds

    def request_force_release(
        self,
        *,
        host_id: str,
        actor_user_id: int,
        idempotency_key: str,
        reason: str,
        evidence: object,
    ) -> RuntimeHostRecoveryOperation:
        """请求强制释放离线 Host：校验证据、创建恢复操作并发起隔离与审批。

        Args:
            host_id: 目标 Host UUID。
            actor_user_id: 发起人用户 ID。
            idempotency_key: 幂等键；同键同输入的重复请求返回既有操作。
            reason: 强制释放原因（10-500 字符）。
            evidence: Host 隔离证据，字段须恰为要求集且布尔项全为真。

        Returns:
            恢复操作记录；提交审批后处于 pending_approval 状态。

        Raises:
            ValueError: 入参校验失败、Host 不满足离线条件或幂等键被不同输入复用。
            RuntimeError: 审批请求创建失败或 Gateway 隔离失败。
        """
        host_uuid = self._uuid(host_id, "host_id")
        actor = self._positive(actor_user_id, "actor_user_id")
        key = str(idempotency_key or "")
        if not _IDEMPOTENCY.fullmatch(key):
            raise ValueError("idempotency_key is invalid")
        normalized_reason = str(reason or "").strip()
        if not 10 <= len(normalized_reason) <= 500:
            raise ValueError("reason is invalid")
        proof = self._evidence(evidence)
        now = self._clock()
        with transaction.atomic():
            repeated = RuntimeHostRecoveryOperation.objects.select_for_update().filter(
                idempotency_key=key
            ).first()
            if repeated is not None:
                if (
                    repeated.host_id != host_uuid
                    or repeated.requested_by_user_id != actor
                    or repeated.reason != normalized_reason
                    or repeated.evidence_json != proof
                ):
                    raise ValueError("idempotency_key was reused with different input")
                return repeated
            host = RuntimeHost.objects.select_for_update().filter(id=host_uuid).first()
            self._assert_host_offline(host, now)
            operation = RuntimeHostRecoveryOperation.objects.create(
                host=host,
                host_instance_id=host.host_instance_id,
                requested_by_user_id=actor,
                state="requested",
                idempotency_key=key,
                reason=normalized_reason,
                evidence_json=proof,
            )
        approval = self._create_approval({
            "requester_id": actor,
            "subject_type": "runtime_host_force_release",
            "subject_id": str(operation.id),
            "reason": normalized_reason,
            "danger_level": 4,
            "required_reviewers": 2,
            "self_approval_allowed": False,
            "requires_step_up": True,
            "pending_context": {
                "operation_id": str(operation.id),
                "host_id": str(host_uuid),
                "host_instance_id": str(operation.host_instance_id),
            },
        })
        if not isinstance(approval, Mapping) or not approval.get("uuid"):
            raise RuntimeError("approval request creation failed")
        approval_uuid = self._uuid(approval["uuid"], "approval_request_uuid")
        payload = {
            "schema_version": 1,
            "request_id": str(operation.id),
            "host_id": str(host_uuid),
            "host_instance_id": str(operation.host_instance_id),
            "reason": "admin_forced",
        }
        result = self._gateway.quarantine_host_instance(payload)
        if (
            not isinstance(result, Mapping)
            or result.get("status") != "quarantined"
            or result.get("host_id") != str(host_uuid)
            or result.get("host_instance_id") != str(operation.host_instance_id)
        ):
            raise RuntimeError("Gateway Host quarantine failed")
        with transaction.atomic():
            operation = RuntimeHostRecoveryOperation.objects.select_for_update().get(
                id=operation.id
            )
            host = RuntimeHost.objects.select_for_update().get(id=host_uuid)
            if host.host_instance_id != operation.host_instance_id:
                raise RuntimeError("Runtime Host instance changed during quarantine")
            host.status = RuntimeHostStatus.QUARANTINED
            host.draining = True
            host.drain_reason = "permanent_host_recovery_pending_approval"
            host.save(update_fields=["status", "draining", "drain_reason", "updated_at"])
            operation.approval_request_uuid = approval_uuid
            operation.state = "pending_approval"
            operation.quarantined_at = now
            operation.save(update_fields=[
                "approval_request_uuid",
                "state",
                "quarantined_at",
                "updated_at",
            ])
        self._audit("runtime.host_force_release.requested", actor, operation)
        return operation

    def execute_force_release(
        self,
        *,
        operation_id: str,
        actor_user_id: int,
    ) -> RuntimeHostRecoveryOperation:
        """执行已通过审批的强制释放：释放全部租约与容量并完成恢复操作。

        Args:
            operation_id: 恢复操作 UUID。
            actor_user_id: 执行人用户 ID。

        Returns:
            恢复操作记录；已 completed 时原样返回（幂等）。

        Raises:
            ValueError: 操作不存在或入参校验失败。
            RuntimeError: 操作不在 pending_approval 状态、审批未通过、隔离已失效或容量未收敛。
        """
        operation_uuid = self._uuid(operation_id, "operation_id")
        actor = self._positive(actor_user_id, "actor_user_id")
        now = self._clock()
        with transaction.atomic():
            operation = RuntimeHostRecoveryOperation.objects.select_for_update().select_related(
                "host"
            ).filter(id=operation_uuid).first()
            if operation is None:
                raise ValueError("Host recovery operation is unavailable")
            if operation.state == "completed":
                return operation
            if operation.state != "pending_approval" or operation.approval_request_uuid is None:
                raise RuntimeError("Host recovery operation is not pending approval")
            approval = self._resolve_approval(str(operation.approval_request_uuid))
            if (
                not isinstance(approval, Mapping)
                or approval.get("status") != "approved"
                or approval.get("subject_type") != "runtime_host_force_release"
                or approval.get("subject_id") != str(operation.id)
                or not self._is_valid_force_release_approval(approval)
            ):
                raise RuntimeError("Host force release is not approved")
            host = RuntimeHost.objects.select_for_update().get(id=operation.host_id)
            if (
                host.host_instance_id != operation.host_instance_id
                or host.status != RuntimeHostStatus.QUARANTINED
                or not host.draining
            ):
                raise RuntimeError("Runtime Host quarantine is no longer valid")
            leases = tuple(
                RuntimeLease.objects.select_for_update()
                .select_related("placement")
                .filter(host=host)
                .exclude(state=RuntimeLeaseState.RELEASED)
                .order_by("fencing_epoch")
            )
            released = 0
            for lease in leases:
                if lease.allocated_cpu_millicores:
                    RuntimeLeaseService._release_capacity(lease)
                lease.state = RuntimeLeaseState.RELEASED
                lease.release_reason = "permanent_host_isolated"
                lease.forced_with_unsaved_risk = True
                lease.released_at = now
                lease.save(update_fields=[
                    "state",
                    "release_reason",
                    "forced_with_unsaved_risk",
                    "released_at",
                    "updated_at",
                ])
                released += 1
            RuntimePlacement.objects.select_for_update().filter(
                host=host,
                is_current=True,
            ).update(is_current=False, released_at=now)
            host.refresh_from_db()
            if any((
                host.allocated_cpu_millicores,
                host.allocated_memory_bytes,
                host.allocated_disk_bytes,
                host.running_count,
                host.starting_count,
            )):
                raise RuntimeError("Runtime Host capacity did not converge")
            operation.state = "completed"
            operation.executed_by_user_id = actor
            operation.released_lease_count = released
            operation.completed_at = now
            operation.error_code = ""
            operation.save(update_fields=[
                "state",
                "executed_by_user_id",
                "released_lease_count",
                "completed_at",
                "error_code",
                "updated_at",
            ])
        self._audit("runtime.host_force_release.completed", actor, operation)
        return operation

    def _assert_host_offline(self, host, now: datetime) -> None:
        """断言 Host 处于离线状态且离线时长满足最小要求。

        Args:
            host: Host 记录，可为 None。
            now: 当前时间。

        Raises:
            ValueError: Host 不存在、状态不是 OFFLINE/QUARANTINED 或离线时长不足。
        """
        if host is None or host.status not in {
            RuntimeHostStatus.OFFLINE,
            RuntimeHostStatus.QUARANTINED,
        }:
            raise ValueError("Runtime Host is not offline")
        if (
            host.last_seen_at is None
            or host.last_seen_at > now - timedelta(seconds=self._minimum_offline_seconds)
        ):
            raise ValueError("Runtime Host offline interval is insufficient")

    @staticmethod
    def _evidence(value: object) -> dict[str, object]:
        """校验并归一化 Host 隔离证据结构。

        Args:
            value: 原始证据对象。

        Returns:
            含全部要求字段的证据字典。

        Raises:
            ValueError: 字段集合不符、布尔证据项非全真或 evidence_reference 不合法。
        """
        if not isinstance(value, Mapping) or set(value) != _EVIDENCE_FIELDS:
            raise ValueError("Host isolation evidence fields are invalid")
        result = dict(value)
        for field in _EVIDENCE_FIELDS - {"evidence_reference"}:
            if result[field] is not True:
                raise ValueError("Host isolation evidence is incomplete")
        reference = str(result["evidence_reference"] or "")
        if (
            not 10 <= len(reference) <= 500
            or "://" not in reference
            or any(char in reference for char in "\r\n ")
        ):
            raise ValueError("Host isolation evidence reference is invalid")
        result["evidence_reference"] = reference
        return result

    @staticmethod
    def _uuid(value: object, field: str) -> uuid.UUID:
        """将值解析为 UUID。

        Args:
            value: 待解析的值。
            field: 字段名（用于错误信息）。

        Returns:
            UUID 对象。

        Raises:
            ValueError: 值不是合法 UUID。
        """
        try:
            return uuid.UUID(str(value))
        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError(f"{field} must be a UUID") from error

    @staticmethod
    def _positive(value: object, field: str) -> int:
        """校验值为正整数（布尔不算）。

        Args:
            value: 待校验的值。
            field: 字段名（用于错误信息）。

        Returns:
            正整数本身。

        Raises:
            ValueError: 不是正整数。
        """
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{field} is invalid")
        return value

    @staticmethod
    def _is_valid_force_release_approval(approval: Mapping[str, object]) -> bool:
        """判断审批结果是否满足强制释放的审核人要求。

        Args:
            approval: 审批结果映射。

        Returns:
            双审核人，或单审核人且允许自审并强制 step-up 时返回 True。
        """
        if approval.get("required_reviewers") == 2:
            return True
        return (
            approval.get("required_reviewers") == 1
            and approval.get("self_approval_allowed") is True
            and approval.get("requires_step_up") is True
        )

    @staticmethod
    def _default_create_approval(value: dict[str, object]):
        """用 Guard 异步审批替代旧 ApprovalService。"""
        from src.apps.core.guard.contracts import (
            ActorKind,
            GuardActor,
            GuardIntent,
            Outcome,
            ScopeRef,
        )
        from src.apps.core.guard.services.entry import GuardEntry

        pending = value.get("pending_context")
        pending_context = pending if isinstance(pending, Mapping) else {}
        operation_id = str(
            pending_context.get("operation_id") or value.get("subject_id") or ""
        )
        payload = {
            "operation_id": operation_id,
            "host_id": str(pending_context.get("host_id") or ""),
            "host_instance_id": str(pending_context.get("host_instance_id") or ""),
            "reason": str(value.get("reason") or "")[:500],
        }
        result = GuardEntry().submit(
            GuardIntent(
                kind_id="runtime.host.force_release",
                payload=payload,
                scope=ScopeRef(kind="system", id="runtime"),
            ),
            GuardActor(
                kind=ActorKind.USER,
                user_id=int(value["requester_id"]),
            ),
            idempotency_key=f"runtime-host-force-release:{operation_id}",
        )
        return {
            "uuid": result.guard_id,
            "status": "approved" if result.outcome is Outcome.PASS else "pending",
        }

    @staticmethod
    def _default_resolve_approval(approval_id: str):
        """从 Guard 审批请求或确认记录恢复一次性的放行状态。"""
        from src.apps.core.guard.models import GuardConfirmation, GuardRequest

        request = GuardRequest.objects.filter(id=approval_id).first()
        if request is not None:
            policy = request.policy_snapshot if isinstance(request.policy_snapshot, Mapping) else {}
            stages = policy.get("stages")
            approved = request.status in {"approved", "dispatched", "succeeded"}
            return {
                "status": "approved" if approved else request.status,
                "subject_type": "runtime_host_force_release",
                "subject_id": str((request.payload or {}).get("operation_id") or ""),
                "required_reviewers": max(1, len(stages)) if isinstance(stages, list) else 1,
                "self_approval_allowed": bool(policy.get("allow_self_approval", False)),
                "requires_step_up": bool(policy.get("step_up_required", False)),
            }
        confirmation = GuardConfirmation.objects.filter(id=approval_id).first()
        if confirmation is None:
            return None
        approved = confirmation.status in {"confirmed", "dispatched", "succeeded"}
        return {
            "status": "approved" if approved else confirmation.status,
            "subject_type": "runtime_host_force_release",
            "subject_id": str((confirmation.payload or {}).get("operation_id") or ""),
            "required_reviewers": 1,
            "self_approval_allowed": True,
            "requires_step_up": True,
        }

    @staticmethod
    def _audit(action_id: str, actor: int, operation) -> None:
        """写入恢复操作审计记录；审计写入失败时静默忽略，不影响主流程。

        Args:
            action_id: 审计动作 ID。
            actor: 操作人用户 ID。
            operation: 恢复操作记录。
        """
        try:
            from src.apps.core.audit.publisher import AuditPublisher

            AuditPublisher.write(
                action_id=action_id,
                actor=actor,
                payload={
                    "operation_id": str(operation.id),
                    "host_id": str(operation.host_id),
                    "state": operation.state,
                    "released_lease_count": operation.released_lease_count,
                },
                content_params={
                    "operation_id": str(operation.id),
                    "host_id": str(operation.host_id),
                },
                target_type="runtime_host",
                target_id=str(operation.host_id),
            )
        except Exception:
            return


__all__ = ["RuntimeHostRecoveryService"]
