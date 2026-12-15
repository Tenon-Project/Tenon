"""节点系统管理操作的 Guard 处理函数。"""
from __future__ import annotations

import json
import uuid as _uuid
from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.contracts import (
    Diff,
    DryRunResult,
    ExecuteContext,
    ExecuteResult,
    GuardKindSpec,
    Headline,
    ImpactBlock,
    ImpactFactor,
    InvalidationVerdict,
    KeyValues,
    PlanBlock,
    PlanStep,
    PreviewBundle,
    Risk,
    ScopeRef,
    TargetRef,
    TargetsBlock,
    TerminalContext,
)


def _load_node_target(node_uuid_raw: object) -> tuple[str, TargetRef]:
    """仅从 DB 只读解析单个节点摘要（绝不发节点 RPC）。"""
    from src.apps.node_manager.models import Node

    node_uuid_str = str(node_uuid_raw or "").strip()
    if node_uuid_str:
        try:
            parsed = _uuid.UUID(node_uuid_str)
            row = (
                Node.objects.filter(uuid=parsed)
                .values("uuid", "name", "node_baseinfo__online")
                .first()
            )
            if row is not None:
                online = row.get("node_baseinfo__online")
                status = (
                    "online"
                    if online is True
                    else ("offline" if online is False else "unknown")
                )
                label = str(row["name"] or row["uuid"])
                return label, TargetRef(
                    id=str(row["uuid"]),
                    label=label,
                    status=status,
                )
        except (TypeError, ValueError):
            pass
    fallback = node_uuid_str or "unknown"
    return fallback, TargetRef(id=fallback, label=fallback, status="unknown")


def _load_nodes_targets(
    raw_node_uuids: object,
    *,
    limit: int = 50,
) -> tuple[tuple[TargetRef, ...], int]:
    """仅从 DB 只读批量解析节点摘要（上限 50，保留真实 total）。"""
    from src.apps.node_manager.models import Node

    if not isinstance(raw_node_uuids, (list, tuple, set, frozenset)):
        return (), 0
    ordered_ids: list[str] = []
    parsed_uuids: list[_uuid.UUID] = []
    seen: set[str] = set()
    for item in raw_node_uuids:
        raw_str = str(item or "").strip()
        if not raw_str or raw_str in seen:
            continue
        seen.add(raw_str)
        ordered_ids.append(raw_str)
        try:
            parsed_uuids.append(_uuid.UUID(raw_str))
        except (TypeError, ValueError):
            continue

    total = len(ordered_ids)
    if not ordered_ids:
        return (), 0
    by_id: dict[str, TargetRef] = {}
    if parsed_uuids:
        rows = (
            Node.objects.filter(uuid__in=parsed_uuids[: max(1, int(limit))])
            .values("uuid", "name", "node_baseinfo__online")
        )
        for row in rows:
            online = row.get("node_baseinfo__online")
            status = (
                "online"
                if online is True
                else ("offline" if online is False else "unknown")
            )
            uid = str(row["uuid"])
            by_id[uid] = TargetRef(
                id=uid,
                label=str(row["name"] or uid),
                status=status,
            )
    items: list[TargetRef] = []
    for raw_id in ordered_ids[: max(1, int(limit))]:
        items.append(
            by_id.get(raw_id)
            or TargetRef(id=raw_id, label=raw_id, status="unknown")
        )
    return tuple(items), total


def _redact_nested_value(value: object, *, depth: int = 0) -> object:
    """递归脱敏嵌套映射与列表中的敏感键，避免 json.dumps 泄露明文凭据。"""
    from src.apps.core.guard.preview_schema import REDACTED_VALUE, is_sensitive_preview_key

    if depth > 16:
        return REDACTED_VALUE
    if isinstance(value, Mapping):
        return {
            str(k): (
                REDACTED_VALUE
                if is_sensitive_preview_key(str(k))
                else _redact_nested_value(v, depth=depth + 1)
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_nested_value(item, depth=depth + 1) for item in value]
    return value


def _flatten_kv_items(
    prefix: str,
    mapping: Mapping[str, object],
    *,
    max_items: int = 20,
) -> list[tuple[str, str]]:
    """把嵌套字典安全展平为键值对列表，敏感键交由 sanitize_preview_bundle 脱敏。"""
    pairs: list[tuple[str, str]] = []
    for key, value in mapping.items():
        if len(pairs) >= max_items:
            break
        full_key = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, Mapping):
            pairs.extend(
                _flatten_kv_items(
                    full_key,
                    value,
                    max_items=max_items - len(pairs),
                )
            )
        elif isinstance(value, (list, tuple)):
            cleaned_seq = _redact_nested_value(value)
            pairs.append(
                (full_key, json.dumps(cleaned_seq, ensure_ascii=False, default=str))
            )
        elif value is not None:
            pairs.append((full_key, str(value)))
    return pairs


@dataclass(frozen=True)
class NodeSystemManagePayload:
    """节点服务/防火墙受控操作 payload。"""

    node_uuid: str
    operation_id: str
    domain: str
    operation: str
    resource_id: str = ""
    service_ids: tuple[str, ...] = ()
    rule: Mapping[str, object] | None = None


class NodeSystemManageGuard:
    """节点系统管理受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按节点解析资源范围。"""
        node_uuid = str(payload.get("node_uuid") or "")
        if not node_uuid:
            return None
        return ScopeRef(kind="node", id=node_uuid)

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示节点信息、待执行的系统管理动作与参数。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle

        node_name, target_ref = _load_node_target(payload.get("node_uuid"))
        domain = str(payload.get("domain") or "")
        operation = str(payload.get("operation") or "")
        resource_id = str(payload.get("resource_id") or "")
        service_ids = payload.get("service_ids")
        rule = payload.get("rule")

        kv_items: list[tuple[str, str]] = [
            ("管理域", domain or "-"),
            ("操作动作", operation or "-"),
        ]
        if resource_id:
            kv_items.append(("目标资源", resource_id))
        if isinstance(service_ids, (list, tuple)) and service_ids:
            kv_items.append(
                ("服务列表", ", ".join(str(item) for item in service_ids[:20]))
            )
        if isinstance(rule, Mapping):
            kv_items.extend(_flatten_kv_items("rule", rule, max_items=15))

        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="system_manage",
                object_kind="node",
                count=1,
                object_label=node_name,
            ),
            blocks=(
                TargetsBlock(kind="node", items=(target_ref,), total=1),
                KeyValues(items=tuple(kv_items)),
                ImpactBlock(
                    reversible=False,
                    factors=(
                        ImpactFactor(
                            label_key="guard.impact.system_control",
                            risk=risk,
                            detail=f"将在节点 {node_name} 执行 {domain}/{operation}，可能影响服务状态或网络连通性",
                        ),
                    ),
                ),
            ),
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        domain = str(payload.get("domain") or "")
        operation = str(payload.get("operation") or "")
        return f"节点系统管理：{domain}/{operation}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后下发系统管理操作。"""
        from src.apps.node_manager.models import NodeSystemManagementOperation
        from src.apps.node_manager.services.system_management import (
            NodeSystemManagementService,
        )

        operation_id = str(ctx.payload.get("operation_id") or "")
        if not operation_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_operation_id"})
        operation = NodeSystemManagementOperation.objects.filter(
            operation_id=operation_id,
        ).only("requested_by_id").first()
        if operation is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "operation_not_found"})
        if ctx.actor.user_id is None or operation.requested_by_id != ctx.actor.user_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "actor_mismatch"})
        NodeSystemManagementService.dispatch(operation_id, approved=True)
        return ExecuteResult(ok=True, accepted=True, status="dispatched")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """操作已结束或不存在时失效。"""
        from src.apps.node_manager.models import NodeSystemManagementOperation

        operation_id = str(payload.get("operation_id") or "")
        item = NodeSystemManagementOperation.objects.filter(
            operation_id=operation_id,
        ).first()
        if item is None:
            return InvalidationVerdict(valid=False, reason="operation_not_found")
        if item.status not in {
            NodeSystemManagementOperation.Status.WAITING_APPROVAL,
            NodeSystemManagementOperation.Status.PENDING,
        }:
            return InvalidationVerdict(valid=False, reason=f"operation_{item.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把等待中的操作收敛为失败。"""
        from django.utils import timezone

        from src.apps.node_manager.models import NodeSystemManagementOperation

        operation_id = str(ctx.payload.get("operation_id") or "")
        NodeSystemManagementOperation.objects.filter(
            operation_id=operation_id,
            status=NodeSystemManagementOperation.Status.WAITING_APPROVAL,
        ).update(
            status=NodeSystemManagementOperation.Status.FAILED,
            completed_at=timezone.now(),
            error_code="guard_rejected",
            error_message="Guard 拒绝、取消或失效",
        )

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """系统管理操作不可修订。"""
        raise ValueError("节点系统管理操作不支持修订")

    def undo(self, ctx) -> None:
        """系统管理操作不支持撤销。"""
        raise ValueError("节点系统管理操作不支持撤销")


@dataclass(frozen=True)
class NodeMaintenanceEnterPayload:
    """节点进入维护模式的 Guard payload。"""

    window_id: str
    node_uuid: str
    reason: str
    task_strategy: str
    expires_at: str


class NodeMaintenanceEnterGuard:
    """节点维护模式进入操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按节点解析范围。"""
        node_uuid = str(payload.get("node_uuid") or "")
        if not node_uuid:
            return None
        return ScopeRef(kind="node", id=node_uuid)

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示节点进入维护模式的目标、策略、窗口信息与影响。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle

        node_name, target_ref = _load_node_target(payload.get("node_uuid"))
        window_id = str(payload.get("window_id") or "")
        task_strategy = str(payload.get("task_strategy") or "")
        expires_at = str(payload.get("expires_at") or "")
        reason = str(payload.get("reason") or "")

        strategy_labels = {
            "block_only": "仅阻止新任务",
            "wait": "等待现有任务",
            "drain": "请求排空",
            "pause": "超时后等待人工处理",
            "cordon": "禁止新调度",
            "cordon + drain": "禁止调度并排空",
        }
        strategy_display = strategy_labels.get(task_strategy, task_strategy or "-")

        kv_items = (
            ("维护窗口", window_id or "-"),
            ("任务策略", strategy_display),
            ("到期时间", expires_at or "-"),
            ("进入原因", reason or "-"),
        )
        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="enter_maintenance",
                object_kind="node",
                count=1,
                object_label=node_name,
            ),
            blocks=(
                TargetsBlock(kind="node", items=(target_ref,), total=1),
                KeyValues(items=kv_items),
                ImpactBlock(
                    reversible=True,
                    factors=(
                        ImpactFactor(
                            label_key="guard.impact.node_drain",
                            risk=risk,
                            detail=f"节点 {node_name} 将进入维护模式（策略：{task_strategy or 'block_only'}），新任务将被屏蔽或排空",
                        ),
                    ),
                ),
            ),
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"节点维护模式：{payload.get('reason')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后恢复维护窗口预检与排空。"""
        from src.apps.node_manager.services.maintenance_mode import (
            NodeMaintenanceModeService,
        )

        window_id = str(ctx.payload.get("window_id") or "")
        if not window_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_window_id"})
        NodeMaintenanceModeService.resume_approved(window_id, ctx.guard_id)
        return ExecuteResult(ok=True, accepted=True, status="resumed")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """窗口已结束时失效。"""
        from src.apps.node_manager.models import NodeMaintenanceWindow

        window = NodeMaintenanceWindow.objects.filter(
            window_id=str(payload.get("window_id") or ""),
        ).first()
        if window is None:
            return InvalidationVerdict(valid=False, reason="window_not_found")
        if window.status != NodeMaintenanceWindow.Status.WAITING_APPROVAL:
            return InvalidationVerdict(valid=False, reason=f"window_{window.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时收敛维护窗口。"""
        from django.utils import timezone

        from src.apps.node_manager.models import NodeMaintenanceWindow

        status = (
            NodeMaintenanceWindow.Status.CANCELLED
            if ctx.status in {"cancelled", "withdrawn", "expired"}
            else NodeMaintenanceWindow.Status.FAILED
        )
        NodeMaintenanceWindow.objects.filter(
            window_id=str(ctx.payload.get("window_id") or ""),
            status=NodeMaintenanceWindow.Status.WAITING_APPROVAL,
        ).update(
            status=status,
            completed_at=timezone.now(),
            error_code="guard_rejected",
            error_message="Guard 拒绝、取消或失效",
        )

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """维护窗口不可修订。"""
        raise ValueError("节点维护模式不支持修订")

    def undo(self, ctx) -> None:
        """维护窗口不支持撤销。"""
        raise ValueError("节点维护模式不支持撤销")


@dataclass(frozen=True)
class NodeMaintenanceWindowPayload:
    """节点系统维护任务 payload。"""

    operation_id: str
    node_uuid: str
    operation: str


class NodeMaintenanceWindowGuard:
    """节点系统维护任务受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按节点解析范围。"""
        node_uuid = str(payload.get("node_uuid") or "")
        return ScopeRef(kind="node", id=node_uuid) if node_uuid else None

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示节点系统维护目标、执行步骤与影响。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle
        from src.apps.node_manager.models import NodeMaintenanceOperation

        node_name, target_ref = _load_node_target(payload.get("node_uuid"))
        node_uuid_raw = str(payload.get("node_uuid") or "").strip()
        operation = str(payload.get("operation") or "")
        operation_id = str(payload.get("operation_id") or "").strip()

        op_row = None
        if operation_id and node_uuid_raw:
            try:
                op_row = NodeMaintenanceOperation.objects.filter(
                    operation_id=_uuid.UUID(operation_id),
                    node_id=_uuid.UUID(node_uuid_raw),
                ).first()
            except (TypeError, ValueError):
                op_row = None

        steps: list[PlanStep] = [
            PlanStep(
                label="预检与互斥锁定",
                detail=f"校验节点 {node_name} 系统维护能力并锁定维护窗口",
                batch=1,
            )
        ]
        if op_row is not None:
            pkg_detail = ""
            if op_row.packages:
                pkg_detail = f"软件包：{', '.join(str(p) for p in op_row.packages[:10])}"
            elif op_row.update_ids:
                pkg_detail = f"更新项：{', '.join(str(u) for u in op_row.update_ids[:10])}"
            else:
                pkg_detail = f"维护类型：{op_row.package_kind}"
            steps.append(
                PlanStep(
                    label=f"执行维护：{operation or op_row.operation}",
                    detail=pkg_detail,
                    batch=2,
                )
            )
        else:
            steps.append(
                PlanStep(
                    label=f"执行维护：{operation or 'system_maintenance'}",
                    detail=f"在节点 {node_name} 下发受控系统维护任务",
                    batch=2,
                )
            )
        steps.append(
            PlanStep(
                label="结果回执与重启状态检查",
                detail="记录系统变更状态并回写 Guard 终态",
                batch=3,
            )
        )

        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="maintenance_window",
                object_kind="node",
                count=1,
                object_label=node_name,
            ),
            blocks=(
                TargetsBlock(kind="node", items=(target_ref,), total=1),
                PlanBlock(strategy=operation or "maintenance", steps=tuple(steps)),
                ImpactBlock(
                    reversible=False,
                    factors=(
                        ImpactFactor(
                            label_key="guard.impact.system_package_mutation",
                            risk=risk,
                            detail=f"将在节点 {node_name} 执行受控系统维护（{operation or '-'}），可能修改系统包或触发重启需求",
                        ),
                    ),
                ),
            ),
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"节点系统维护：{payload.get('operation')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后恢复维护任务下发。"""
        from src.apps.node_manager.services.system_maintenance import (
            NodeMaintenanceService,
        )

        operation_id = str(ctx.payload.get("operation_id") or "")
        if not operation_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_operation_id"})
        NodeMaintenanceService.resume_approved(operation_id, ctx.guard_id)
        return ExecuteResult(ok=True, accepted=True, status="resumed")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """操作已结束时失效。"""
        from src.apps.node_manager.models import NodeMaintenanceOperation

        operation = NodeMaintenanceOperation.objects.filter(
            operation_id=str(payload.get("operation_id") or ""),
        ).first()
        if operation is None:
            return InvalidationVerdict(valid=False, reason="operation_not_found")
        if operation.status != NodeMaintenanceOperation.Status.WAITING_APPROVAL:
            return InvalidationVerdict(valid=False, reason=f"operation_{operation.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把等待中的维护任务收敛为取消。"""
        from django.utils import timezone

        from src.apps.node_manager.models import NodeMaintenanceOperation

        NodeMaintenanceOperation.objects.filter(
            operation_id=str(ctx.payload.get("operation_id") or ""),
            status=NodeMaintenanceOperation.Status.WAITING_APPROVAL,
        ).update(
            status=NodeMaintenanceOperation.Status.CANCELLED,
            completed_at=timezone.now(),
            error_code="guard_rejected",
            error_message="Guard 拒绝、取消或失效",
        )

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """维护任务不可修订。"""
        raise ValueError("节点系统维护任务不支持修订")

    def undo(self, ctx) -> None:
        """维护任务不支持撤销。"""
        raise ValueError("节点系统维护任务不支持撤销")


@dataclass(frozen=True)
class NodeMaintenancePreviewPayload:
    """节点维护预览执行 payload。"""

    preview_id: str
    node_uuid: str
    snapshot_sha256: str
    volume_deletion: bool
    execution_request_id: str


class NodeMaintenancePreviewGuard:
    """节点维护预览执行受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按节点解析范围。"""
        node_uuid = str(payload.get("node_uuid") or "")
        return ScopeRef(kind="node", id=node_uuid) if node_uuid else None

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示节点维护预览清理计划、干跑快照摘要与数据卷删除影响。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview

        node_name, target_ref = _load_node_target(payload.get("node_uuid"))
        node_uuid_raw = str(payload.get("node_uuid") or "").strip()
        preview_id = str(payload.get("preview_id") or "").strip()
        snapshot_sha256 = str(payload.get("snapshot_sha256") or "")
        volume_deletion = bool(payload.get("volume_deletion"))

        preview_row = None
        if preview_id and node_uuid_raw:
            try:
                preview_row = NodeMaintenancePreview.objects.filter(
                    preview_id=_uuid.UUID(preview_id),
                    node_id=_uuid.UUID(node_uuid_raw),
                ).first()
            except (TypeError, ValueError):
                preview_row = None

        steps: list[PlanStep] = []
        dry_run_block: DryRunResult | None = None
        if preview_row is not None:
            selected_ids = list(preview_row.selected_resource_ids or [])
            items = list(
                MaintenancePreviewItem.objects.filter(
                    preview=preview_row,
                    resource_id__in=selected_ids,
                ).order_by("resource_type", "resource_id")[:20]
            )
            reclaim_total = sum(int(item.reclaimable_bytes or 0) for item in items)
            for idx, item in enumerate(items[:10], start=1):
                steps.append(
                    PlanStep(
                        label=f"清理 {item.resource_type}",
                        detail=f"{item.resource_id}（可回收 {int(item.reclaimable_bytes or 0)} 字节）",
                        batch=idx,
                    )
                )
            if not steps:
                steps.append(
                    PlanStep(
                        label=f"执行 {preview_row.kind} 清理",
                        detail=f"选中资源 {len(selected_ids)} 项（sha256:{snapshot_sha256[:12]}）",
                        batch=1,
                    )
                )
            dry_run_block = DryRunResult(
                ok=True,
                output=(
                    f"冻结预览快照（{preview_row.kind}）：选中 {len(selected_ids)} 项资源，"
                    f"预计可回收 {reclaim_total} 字节，摘要 {snapshot_sha256[:12]}"
                ),
            )
        else:
            steps.append(
                PlanStep(
                    label="按冻结预览执行清理",
                    detail=f"预览 {preview_id or '-'}（sha256:{snapshot_sha256[:12] or '-'}）",
                    batch=1,
                )
            )
            if snapshot_sha256:
                dry_run_block = DryRunResult(
                    ok=True,
                    output=f"已绑定不可变快照摘要：{snapshot_sha256[:16]}",
                )

        factors: list[ImpactFactor] = [
            ImpactFactor(
                label_key="guard.impact.maintenance_cleanup",
                risk=risk,
                detail=f"将按冻结快照在节点 {node_name} 清理选定资源，清理后不可恢复",
            )
        ]
        if volume_deletion:
            factors.append(
                ImpactFactor(
                    label_key="guard.impact.volume_deletion",
                    risk=Risk.CRITICAL,
                    detail="本次操作包含数据卷删除，持久化数据将被永久清除",
                )
            )

        blocks: list[object] = [
            TargetsBlock(kind="node", items=(target_ref,), total=1),
            PlanBlock(
                strategy=preview_row.kind if preview_row is not None else "maintenance_cleanup",
                steps=tuple(steps),
            ),
        ]
        if dry_run_block is not None:
            blocks.append(dry_run_block)
        blocks.append(ImpactBlock(reversible=False, factors=tuple(factors)))

        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="maintenance_apply",
                object_kind="node",
                count=1,
                object_label=node_name,
            ),
            blocks=tuple(blocks),  # type: ignore[arg-type]
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"节点维护预览执行：{payload.get('preview_id')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后恢复维护预览执行。"""
        from src.apps.node_manager.services.maintenance_preview import (
            MaintenancePreviewService,
        )

        preview_id = str(ctx.payload.get("preview_id") or "")
        if not preview_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_preview_id"})
        resumed = MaintenancePreviewService.resume_approved_execution(
            preview_id,
            ctx.guard_id,
        )
        return ExecuteResult(ok=bool(resumed), accepted=bool(resumed), status="resumed")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """预览已结束时失效。"""
        from src.apps.node_manager.models import NodeMaintenancePreview

        preview = NodeMaintenancePreview.objects.filter(
            preview_id=str(payload.get("preview_id") or ""),
        ).first()
        if preview is None:
            return InvalidationVerdict(valid=False, reason="preview_not_found")
        if preview.status != NodeMaintenancePreview.Status.WAITING_APPROVAL:
            return InvalidationVerdict(valid=False, reason=f"preview_{preview.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时收敛维护预览。"""
        from django.utils import timezone

        from src.apps.node_manager.models import NodeMaintenancePreview

        NodeMaintenancePreview.objects.filter(
            preview_id=str(ctx.payload.get("preview_id") or ""),
            status=NodeMaintenancePreview.Status.WAITING_APPROVAL,
        ).update(
            status=NodeMaintenancePreview.Status.CANCELLED,
            executed_at=timezone.now(),
        )

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """维护预览不可修订。"""
        raise ValueError("维护预览执行不支持修订")

    def undo(self, ctx) -> None:
        """维护预览不支持撤销。"""
        raise ValueError("维护预览执行不支持撤销")


def build_node_maintenance_window_kind() -> GuardKindSpec:
    """返回节点系统维护任务的受控操作类型声明。"""
    return GuardKindSpec(
        id="node.maintenance.window",
        owner="node_manager",
        label_key="guard.kinds.nodeMaintenanceWindow",
        payload_schema=NodeMaintenanceWindowPayload,
        base_risk=Risk.CRITICAL,
        scope_kind="node",
        assessors=(),
        grant_match_fields=("node_uuid", "operation"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=NodeMaintenanceWindowGuard,
    )


def build_node_maintenance_preview_kind() -> GuardKindSpec:
    """返回节点维护预览执行的受控操作类型声明。"""
    return GuardKindSpec(
        id="node.maintenance.preview_apply",
        owner="node_manager",
        label_key="guard.kinds.nodeMaintenancePreviewApply",
        payload_schema=NodeMaintenancePreviewPayload,
        base_risk=Risk.CRITICAL,
        scope_kind="node",
        assessors=(),
        grant_match_fields=("preview_id", "snapshot_sha256"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=NodeMaintenancePreviewGuard,
    )


@dataclass(frozen=True)
class ClusterMaintenanceRunPayload:
    """集群滚动维护运行 payload。"""

    run_id: str
    action_type: str
    node_uuids: tuple[str, ...]
    volume_deletion: bool


class ClusterMaintenanceRunGuard:
    """集群滚动维护受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """滚动维护跨集群，按系统范围处理。"""
        return ScopeRef(kind="system", id="cluster_maintenance")

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示集群滚动维护的批次计划、目标节点与影响。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceRun

        run_id_raw = str(payload.get("run_id") or "").strip()
        action_type = str(payload.get("action_type") or "")
        volume_deletion = bool(payload.get("volume_deletion"))
        raw_node_uuids = payload.get("node_uuids")
        requested_uuids: list[str] = []
        requested_seen: set[str] = set()
        if isinstance(raw_node_uuids, (list, tuple, set, frozenset)):
            for item in raw_node_uuids:
                raw_str = str(item or "").strip()
                if not raw_str:
                    continue
                try:
                    norm = str(_uuid.UUID(raw_str))
                except (TypeError, ValueError):
                    norm = raw_str
                if norm not in requested_seen:
                    requested_seen.add(norm)
                    requested_uuids.append(norm)

        run_row = None
        if run_id_raw:
            try:
                run_row = ClusterMaintenanceRun.objects.filter(
                    run_id=_uuid.UUID(run_id_raw)
                ).first()
            except (TypeError, ValueError):
                run_row = None

        steps: list[PlanStep] = []
        strategy = "rolling"
        if run_row is not None:
            policy = run_row.batch_policy if isinstance(run_row.batch_policy, Mapping) else {}
            strategy = (
                f"rolling (max_concurrent={policy.get('max_concurrent', 1)}, "
                f"canary={bool(policy.get('canary', False))})"
            )
            snapshot_uuids: list[str] = []
            snapshot_seen: set[str] = set()
            if isinstance(run_row.target_snapshot, list):
                for item in run_row.target_snapshot:
                    if not isinstance(item, Mapping):
                        continue
                    raw_str = str(item.get("node_uuid") or "").strip()
                    if not raw_str:
                        continue
                    try:
                        norm = str(_uuid.UUID(raw_str))
                    except (TypeError, ValueError):
                        norm = raw_str
                    if norm not in snapshot_seen:
                        snapshot_seen.add(norm)
                        snapshot_uuids.append(norm)
            if requested_uuids:
                effective_uuids = [u for u in requested_uuids if u in snapshot_seen]
            else:
                effective_uuids = snapshot_uuids
            targets, total = _load_nodes_targets(effective_uuids, limit=50)
            batches = list(
                ClusterMaintenanceBatch.objects.filter(run=run_row)
                .order_by("ordinal")[:50]
            )
            for batch in batches:
                snap = batch.target_snapshot if isinstance(batch.target_snapshot, list) else []
                if requested_seen:
                    filtered_snap = []
                    for item in snap:
                        if not isinstance(item, Mapping):
                            continue
                        raw_str = str(item.get("node_uuid") or "").strip()
                        try:
                            norm = str(_uuid.UUID(raw_str)) if raw_str else ""
                        except (TypeError, ValueError):
                            norm = raw_str
                        if norm in requested_seen:
                            filtered_snap.append(item)
                    if not filtered_snap:
                        continue
                    snap = filtered_snap
                names = [
                    str(item.get("name") or item.get("node_uuid") or "")
                    for item in snap[:5]
                    if isinstance(item, Mapping)
                ]
                suffix = f" 等共 {len(snap)} 台" if len(snap) > 5 else f"（共 {len(snap)} 台）"
                steps.append(
                    PlanStep(
                        label=f"第 {batch.ordinal} 批",
                        detail=f"节点：{', '.join(names) or '-'}{suffix}",
                        batch=int(batch.ordinal),
                    )
                )
        else:
            targets, total = _load_nodes_targets(requested_uuids, limit=50)

        if not steps:
            steps.append(
                PlanStep(
                    label="第 1 批",
                    detail=f"滚动执行 {action_type or 'maintenance'}，共 {total} 台节点",
                    batch=1,
                )
            )

        factors: list[ImpactFactor] = [
            ImpactFactor(
                label_key="guard.impact.cluster_rolling_maintenance",
                risk=risk,
                detail=f"将分 {len(steps)} 批对 {total} 台节点执行滚动维护（{action_type or '-'}）",
            )
        ]
        if volume_deletion:
            factors.append(
                ImpactFactor(
                    label_key="guard.impact.volume_deletion",
                    risk=Risk.CRITICAL,
                    detail="维护动作包含数据卷删除，持久化数据清除后不可恢复",
                )
            )

        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="cluster_maintenance",
                object_kind="node",
                count=total,
                object_label=action_type or None,
            ),
            blocks=(
                PlanBlock(strategy=strategy, steps=tuple(steps)),
                TargetsBlock(kind="node", items=targets, total=total),
                ImpactBlock(reversible=False, factors=tuple(factors)),
            ),
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"集群滚动维护：{payload.get('action_type')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后恢复滚动维护。"""
        from src.apps.node_manager.services.cluster_maintenance import (
            ClusterMaintenanceService,
        )

        run_id = str(ctx.payload.get("run_id") or "")
        if not run_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_run_id"})
        resumed = ClusterMaintenanceService.resume_approved(run_id, ctx.guard_id)
        return ExecuteResult(ok=bool(resumed), accepted=bool(resumed), status="resumed")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """运行已结束时失效。"""
        from src.apps.node_manager.models import ClusterMaintenanceRun

        run = ClusterMaintenanceRun.objects.filter(
            run_id=str(payload.get("run_id") or ""),
        ).first()
        if run is None:
            return InvalidationVerdict(valid=False, reason="run_not_found")
        if run.status != ClusterMaintenanceRun.Status.WAITING_APPROVAL:
            return InvalidationVerdict(valid=False, reason=f"run_{run.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时收敛滚动维护。"""
        from django.utils import timezone

        from src.apps.node_manager.models import ClusterMaintenanceRun

        ClusterMaintenanceRun.objects.filter(
            run_id=str(ctx.payload.get("run_id") or ""),
            status=ClusterMaintenanceRun.Status.WAITING_APPROVAL,
        ).update(
            status=ClusterMaintenanceRun.Status.CANCELLED,
            completed_at=timezone.now(),
            failure_reason="Guard 拒绝、取消或失效",
        )

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """滚动维护不可修订。"""
        raise ValueError("集群滚动维护不支持修订")

    def undo(self, ctx) -> None:
        """滚动维护不支持撤销。"""
        raise ValueError("集群滚动维护不支持撤销")


def build_cluster_maintenance_run_kind() -> GuardKindSpec:
    """返回集群滚动维护的受控操作类型声明。"""
    return GuardKindSpec(
        id="cluster.maintenance.run",
        owner="node_manager",
        label_key="guard.kinds.clusterMaintenanceRun",
        payload_schema=ClusterMaintenanceRunPayload,
        base_risk=Risk.CRITICAL,
        scope_kind="system",
        assessors=(),
        grant_match_fields=("run_id", "action_type"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=ClusterMaintenanceRunGuard,
    )


@dataclass(frozen=True)
class NodeStorageOperatePayload:
    """节点存储破坏性操作 payload。"""

    operation_id: str
    node_uuid: str
    operation: str
    tier: str
    target_fingerprint: str
    execution_digest: str
    device_model: str = ""
    device_path: str = ""
    data_at_risk_bytes: int = 0


class NodeStorageOperateGuard:
    """节点存储破坏性操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按节点解析范围。"""
        node_uuid = str(payload.get("node_uuid") or "")
        return ScopeRef(kind="node", id=node_uuid) if node_uuid else None

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示磁盘操作目标、参数（敏感键自动脱敏）、可选前后变更对比与影响。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle
        from src.apps.node_manager.models import NodeStorageOperation

        node_name, target_ref = _load_node_target(payload.get("node_uuid"))
        node_uuid_raw = str(payload.get("node_uuid") or "").strip()
        operation_id = str(payload.get("operation_id") or "").strip()
        operation = str(payload.get("operation") or "")
        tier = str(payload.get("tier") or "")
        target_fingerprint = str(payload.get("target_fingerprint") or "")
        device_model = str(payload.get("device_model") or "")
        device_path = str(payload.get("device_path") or "")
        data_at_risk_bytes = int(payload.get("data_at_risk_bytes") or 0)

        op_row = None
        if operation_id and node_uuid_raw:
            try:
                op_row = NodeStorageOperation.objects.filter(
                    operation_id=_uuid.UUID(operation_id),
                    node_id=_uuid.UUID(node_uuid_raw),
                ).first()
            except (TypeError, ValueError):
                op_row = None

        kv_items: list[tuple[str, str]] = [
            ("操作类型", operation or "-"),
            ("风险分级", tier or "-"),
            ("设备路径", device_path or "-"),
            ("设备型号", device_model or "-"),
            ("目标指纹", target_fingerprint or "-"),
            ("风险数据量", f"{data_at_risk_bytes} 字节"),
        ]

        if op_row is not None and isinstance(op_row.request_payload, Mapping):
            kv_items.extend(
                _flatten_kv_items("param", op_row.request_payload, max_items=12)
            )
        for extra_key in ("params", "request_payload"):
            extra_val = payload.get(extra_key)
            if isinstance(extra_val, Mapping):
                kv_items.extend(
                    _flatten_kv_items(extra_key, extra_val, max_items=12)
                )

        diff_block: Diff | None = None
        if op_row is not None and isinstance(op_row.preview, Mapping):
            before_val = op_row.preview.get("before")
            after_val = op_row.preview.get("after")
            if before_val is not None or after_val is not None:
                diff_block = Diff(
                    before=(
                        before_val
                        if isinstance(before_val, str)
                        else json.dumps(before_val, ensure_ascii=False, default=str)
                    ),
                    after=(
                        after_val
                        if isinstance(after_val, str)
                        else json.dumps(after_val, ensure_ascii=False, default=str)
                    ),
                )
            elif op_row.preview.get("affected_partitions"):
                parts = op_row.preview.get("affected_partitions") or []
                diff_block = Diff(
                    before=json.dumps(parts, ensure_ascii=False, default=str),
                    after=f"执行 {operation} 后将变更或清除上述分区数据",
                )

        reversible = tier == "b_reversible"
        label_key = (
            "guard.impact.storage_destructive"
            if tier == "c_destructive"
            else "guard.impact.storage_operation"
        )
        blocks: list[object] = [
            TargetsBlock(kind="node", items=(target_ref,), total=1),
            KeyValues(items=tuple(kv_items)),
        ]
        if diff_block is not None:
            blocks.append(diff_block)
        blocks.append(
            ImpactBlock(
                reversible=reversible,
                factors=(
                    ImpactFactor(
                        label_key=label_key,
                        risk=risk,
                        detail=(
                            f"将在节点 {node_name} 对存储目标"
                            f"（{device_path or target_fingerprint or '-'}）执行 {operation}，"
                            f"风险数据 {data_at_risk_bytes} 字节"
                        ),
                    ),
                ),
            )
        )

        device_or_node = device_path or target_fingerprint or node_name
        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="storage_operate",
                object_kind="storage",
                count=1,
                object_label=device_or_node or None,
            ),
            blocks=tuple(blocks),  # type: ignore[arg-type]
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"节点存储操作：{payload.get('operation')} {payload.get('target_fingerprint')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后下发存储操作。"""
        from src.apps.node_manager.models import NodeStorageOperation
        from src.apps.node_manager.services.storage_approval import dispatch_approved

        operation_id = str(ctx.payload.get("operation_id") or "")
        if not operation_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_operation_id"})
        operation = NodeStorageOperation.objects.filter(
            operation_id=operation_id,
        ).only("requested_by_id").first()
        if operation is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "operation_not_found"})
        if ctx.actor.user_id is None or operation.requested_by_id != ctx.actor.user_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "actor_mismatch"})
        dispatch_approved(operation_id)
        return ExecuteResult(ok=True, accepted=True, status="dispatched")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """操作已结束时失效。"""
        from src.apps.node_manager.models import NodeStorageOperation

        item = NodeStorageOperation.objects.filter(
            operation_id=str(payload.get("operation_id") or ""),
        ).first()
        if item is None:
            return InvalidationVerdict(valid=False, reason="operation_not_found")
        if item.status != NodeStorageOperation.Status.WAITING_APPROVAL:
            return InvalidationVerdict(valid=False, reason=f"operation_{item.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把等待中的存储操作收敛为失败。"""
        from django.utils import timezone

        from src.apps.node_manager.models import NodeStorageOperation

        NodeStorageOperation.objects.filter(
            operation_id=str(ctx.payload.get("operation_id") or ""),
            status=NodeStorageOperation.Status.WAITING_APPROVAL,
        ).update(
            status=NodeStorageOperation.Status.FAILED,
            completed_at=timezone.now(),
            error_code="APPROVAL_DENIED",
            error_message="Guard 拒绝、取消或失效",
        )

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """存储操作不可修订。"""
        raise ValueError("节点存储操作不支持修订")

    def undo(self, ctx) -> None:
        """存储操作不支持撤销。"""
        raise ValueError("节点存储操作不支持撤销")


def build_node_storage_operate_kind() -> GuardKindSpec:
    """返回节点存储破坏性操作的受控操作类型声明。"""
    return GuardKindSpec(
        id="node.storage.operate",
        owner="node_manager",
        label_key="guard.kinds.nodeStorageOperate",
        payload_schema=NodeStorageOperatePayload,
        base_risk=Risk.HIGH,
        scope_kind="node",
        assessors=(),
        grant_match_fields=("operation_id", "target_fingerprint", "execution_digest"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=NodeStorageOperateGuard,
    )


def build_node_maintenance_enter_kind() -> GuardKindSpec:
    """返回节点维护模式进入的受控操作类型声明。"""
    return GuardKindSpec(
        id="node.maintenance.enter",
        owner="node_manager",
        label_key="guard.kinds.nodeMaintenanceEnter",
        payload_schema=NodeMaintenanceEnterPayload,
        base_risk=Risk.HIGH,
        scope_kind="node",
        assessors=(),
        grant_match_fields=("node_uuid", "task_strategy"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=NodeMaintenanceEnterGuard,
    )


def build_node_system_management_kind() -> GuardKindSpec:
    """返回节点系统管理的受控操作类型声明。"""
    return GuardKindSpec(
        id="node.system.manage",
        owner="node_manager",
        label_key="guard.kinds.nodeSystemManage",
        payload_schema=NodeSystemManagePayload,
        base_risk=Risk.HIGH,
        scope_kind="node",
        assessors=(),
        grant_match_fields=("node_uuid", "domain", "operation", "resource_id"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=NodeSystemManageGuard,
    )
