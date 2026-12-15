"""Runtime Host 强制释放的 Guard 处理函数。"""
from __future__ import annotations

import uuid as _uuid
from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.contracts import (
    ExecuteContext,
    ExecuteResult,
    GuardKindSpec,
    Headline,
    ImpactBlock,
    ImpactFactor,
    InvalidationVerdict,
    KeyValues,
    PreviewBundle,
    Risk,
    ScopeRef,
    TargetRef,
    TargetsBlock,
    TerminalContext,
)


@dataclass(frozen=True)
class HostForceReleasePayload:
    """Runtime Host 强制释放 payload。"""

    operation_id: str
    host_id: str
    host_instance_id: str
    reason: str


class HostForceReleaseGuard:
    """Runtime Host 强制释放受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """强制释放属于系统级操作。"""
        return ScopeRef(kind="system", id="runtime")

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示待强制释放的 Runtime Host、受影响租约信息与影响评估。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle
        from src.apps.core.runtime_control.models import (
            RuntimeHost,
            RuntimeLease,
            RuntimeLeaseState,
        )

        host_id_raw = str(payload.get("host_id") or "").strip()
        host_instance_id = str(payload.get("host_instance_id") or "")
        reason = str(payload.get("reason") or "")
        operation_id = str(payload.get("operation_id") or "")

        host = None
        leases: list[RuntimeLease] = []
        lease_total = 0
        if host_id_raw:
            try:
                host_uuid = _uuid.UUID(host_id_raw)
                host = RuntimeHost.objects.filter(id=host_uuid).first()
                leases_qs = (
                    RuntimeLease.objects.filter(host_id=host_uuid)
                    .exclude(state=RuntimeLeaseState.RELEASED)
                    .order_by("fencing_epoch")
                )
                lease_total = leases_qs.count()
                leases = list(leases_qs[:10])
            except (TypeError, ValueError):
                host = None

        host_name = str(host.display_name or host_id_raw) if host is not None else host_id_raw
        host_status = str(host.status or "unknown") if host is not None else "unknown"

        kv_items: list[tuple[str, str]] = [
            ("操作 ID", operation_id or "-"),
            ("主机 ID", host_id_raw or "-"),
            ("主机实例 ID", host_instance_id or "-"),
            ("待释放租约数", str(lease_total)),
            ("强制释放原因", reason or "-"),
        ]
        for idx, lease in enumerate(leases[:5], start=1):
            kv_items.append(
                (
                    f"受影响租约 #{idx}",
                    f"resource={lease.resource_id} state={lease.state} epoch={lease.fencing_epoch}",
                )
            )

        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="force_release",
                object_kind="host",
                count=lease_total,
                object_label=host_name or None,
            ),
            blocks=(
                TargetsBlock(
                    kind="host",
                    items=(
                        TargetRef(
                            id=host_id_raw or "unknown",
                            label=host_name or "unknown",
                            status=host_status,
                            note=f"实例 {host_instance_id or '-'}",
                        ),
                    ),
                    total=1,
                ),
                KeyValues(items=tuple(kv_items)),
                ImpactBlock(
                    reversible=False,
                    factors=(
                        ImpactFactor(
                            label_key="guard.impact.runtime_force_release",
                            risk=risk,
                            detail=(
                                f"将强制隔离主机 {host_name or host_id_raw} 并释放 "
                                f"{lease_total} 个未释放租约，未持久化工作区状态可能丢失"
                            ),
                        ),
                    ),
                ),
            ),
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"强制释放 Runtime Host：{payload.get('host_id')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """执行已批准的强制释放。"""
        from src.apps.core.runtime_control.host_recovery import (
            RuntimeHostRecoveryService,
        )
        from src.apps.core.runtime_control.models import RuntimeHostRecoveryOperation

        operation_id = str(ctx.payload.get("operation_id") or "")
        operation = RuntimeHostRecoveryOperation.objects.filter(id=operation_id).first()
        if operation is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "operation_not_found"})
        if operation.requested_by_user_id is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_requester"})
        if ctx.actor.user_id is None or int(operation.requested_by_user_id) != ctx.actor.user_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "actor_mismatch"})
        RuntimeHostRecoveryService(gateway_client=object()).execute_force_release(
            operation_id=operation_id,
            actor_user_id=int(operation.requested_by_user_id),
        )
        return ExecuteResult(ok=True, accepted=False, status="succeeded")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """操作已结束时失效。"""
        from src.apps.core.runtime_control.models import RuntimeHostRecoveryOperation

        operation_id = str(payload.get("operation_id") or "")
        operation = RuntimeHostRecoveryOperation.objects.filter(id=operation_id).first()
        if operation is None:
            return InvalidationVerdict(valid=False, reason="operation_not_found")
        if operation.state != "pending_approval":
            return InvalidationVerdict(valid=False, reason=f"operation_{operation.state}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把等待中的操作收敛为失败。"""
        from src.apps.core.runtime_control.models import RuntimeHostRecoveryOperation

        operation_id = str(ctx.payload.get("operation_id") or "")
        RuntimeHostRecoveryOperation.objects.filter(
            id=operation_id,
            state="pending_approval",
        ).update(state="failed", error_code="guard_rejected")

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """强制释放不可修订。"""
        raise ValueError("Runtime Host 强制释放不支持修订")

    def undo(self, ctx) -> None:
        """强制释放不可撤销。"""
        raise ValueError("Runtime Host 强制释放不支持撤销")


def build_host_force_release_kind() -> GuardKindSpec:
    """返回 Runtime Host 强制释放的受控操作类型声明。"""
    return GuardKindSpec(
        id="runtime.host.force_release",
        owner="runtime",
        label_key="guard.kinds.hostForceRelease",
        payload_schema=HostForceReleasePayload,
        base_risk=Risk.CRITICAL,
        scope_kind="system",
        assessors=(),
        grant_match_fields=("host_id", "host_instance_id"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=HostForceReleaseGuard,
    )
