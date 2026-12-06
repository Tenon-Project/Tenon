"""把旧审批数据一次性迁移到 Guard 审批内核。

P6 迁移入口：读取 ``core_approval_request`` / ``core_approval_reviewer``，
按 ``subject_type`` 映射到 Guard 受控类型，写入 ``guard_request``、
``guard_stage``、``guard_vote``、``guard_outbox``，并同步 upsert 到
``guard_archive_legacy``。旧表只读不删，映射不到的行只归档。

同一条逻辑同时服务于管理命令与 ``0005_legacy_approvals_to_guard`` 数据迁移，
两者都调用 :func:`run_legacy_approval_migration`，保证行为一致。
"""
from __future__ import annotations

import json
import uuid
from argparse import ArgumentParser
from dataclasses import dataclass, field
from datetime import datetime
from typing import TypeAlias

from django.core.management.base import BaseCommand
from django.db import DatabaseError, connection, models, transaction
from django.utils import timezone

from src.apps.core.guard.canonical import normalized_payload
from src.apps.core.guard.canonical import payload_hash as compute_payload_hash

JsonObject: TypeAlias = dict[str, object]

LEGACY_SOURCE_TABLE = "core_approval_request"
LEGACY_ARCHIVE_NOTE = "legacy approval migration archive"

SUBJECT_CLUSTER_COMMAND = "cluster_command"
SUBJECT_NODE_SYSTEM_MANAGEMENT = "node_system_management"
SUBJECT_NODE_MAINTENANCE = "node_maintenance"
SUBJECT_NODE_MAINTENANCE_WINDOW = "node_maintenance_window"
SUBJECT_NODE_MAINTENANCE_PREVIEW = "node_maintenance_preview"
SUBJECT_CLUSTER_MAINTENANCE_RUN = "cluster_maintenance_run"
SUBJECT_NODE_STORAGE_OPERATION = "node_storage_operation"
SUBJECT_RUNTIME_HOST_FORCE_RELEASE = "runtime_host_force_release"
SUBJECT_PLUGIN_DELEGATED_OPERATION = "plugin_delegated_operation"

KIND_CLUSTER_COMMAND = "cluster.command.execute"
KIND_NODE_SYSTEM_MANAGE = "node.system.manage"
KIND_NODE_MAINTENANCE_WINDOW = "node.maintenance.window"
KIND_NODE_MAINTENANCE_ENTER = "node.maintenance.enter"
KIND_NODE_MAINTENANCE_PREVIEW_APPLY = "node.maintenance.preview_apply"
KIND_CLUSTER_MAINTENANCE_RUN = "cluster.maintenance.run"
KIND_NODE_STORAGE_OPERATE = "node.storage.operate"
KIND_RUNTIME_HOST_FORCE_RELEASE = "runtime.host.force_release"
KIND_PLUGIN_DELEGATED_EXECUTE = "plugin.delegated.execute"

PLUGIN_DELEGATION_SCHEMA = 1
PLUGIN_DELEGATION_SUBJECT_TYPE = "plugin_delegated_operation"

GUARD_REVIEW_SOURCE: JsonObject = {"kind": "permission", "value": "guard.review"}

STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_REJECTED = "rejected"
STATUS_CANCELLED = "cancelled"

GUARD_STATUS_BY_LEGACY_STATUS: dict[str, str] = {
    STATUS_PENDING: STATUS_PENDING,
    STATUS_APPROVED: STATUS_APPROVED,
    STATUS_REJECTED: STATUS_REJECTED,
    STATUS_CANCELLED: STATUS_CANCELLED,
}


@dataclass(frozen=True)
class MigrationModels:
    """迁移所需模型集合，允许数据迁移注入历史模型。"""

    approval_request: type[models.Model]
    approval_reviewer: type[models.Model]
    guard_request: type[models.Model]
    guard_stage: type[models.Model]
    guard_vote: type[models.Model]
    guard_outbox: type[models.Model]
    guard_archive: type[models.Model]
    node_system_operation: type[models.Model] | None
    node_maintenance_operation: type[models.Model] | None
    maintenance_window: type[models.Model] | None
    maintenance_preview: type[models.Model] | None
    maintenance_preview_item: type[models.Model] | None
    cluster_maintenance_run: type[models.Model] | None
    node_storage_operation: type[models.Model] | None
    host_recovery_operation: type[models.Model] | None


@dataclass
class MigrationStats:
    """迁移统计。"""

    total: int = 0
    mapped: int = 0
    unmapped: int = 0
    unknown_subject_type: int = 0
    resumed_archived: int = 0
    terminal_archived: int = 0
    requests_created: int = 0
    requests_existing: int = 0
    stages_created: int = 0
    votes_created: int = 0
    outbox_created: int = 0
    archived: int = 0
    subject_type_counts: dict[str, int] = field(default_factory=dict)
    unknown_subject_types: dict[str, int] = field(default_factory=dict)
    unmapped_reasons: dict[str, int] = field(default_factory=dict)

    def count_subject_type(self, subject_type: str) -> None:
        """累计 subject_type 出现次数。"""
        key = subject_type or "<empty>"
        self.subject_type_counts[key] = self.subject_type_counts.get(key, 0) + 1

    def count_unknown_subject_type(self, subject_type: str) -> None:
        """累计未识别的 subject_type。"""
        key = subject_type or "<empty>"
        self.unknown_subject_type += 1
        self.unknown_subject_types[key] = self.unknown_subject_types.get(key, 0) + 1

    def count_unmapped_reason(self, reason: str) -> None:
        """累计映射失败原因。"""
        self.unmapped += 1
        self.unmapped_reasons[reason] = self.unmapped_reasons.get(reason, 0) + 1


@dataclass(frozen=True)
class MappedPayload:
    """旧审批单映射后的 Guard payload。"""

    kind_id: str
    payload: JsonObject
    scope_kind: str
    scope_id: str
    summary: str


@dataclass(frozen=True)
class MappingOutcome:
    """单条旧审批单的映射结果。"""

    mapped: MappedPayload | None
    unknown_subject_type: bool = False
    reason: str = ""


def default_migration_models() -> MigrationModels:
    """返回运行时（非迁移沙箱）使用的真实模型集合。"""
    from src.apps.core.guard.legacy_models import (
        LegacyApprovalRequest,
        LegacyApprovalReviewer,
    )
    from src.apps.core.guard.models import (
        GuardArchiveLegacy,
        GuardOutbox,
        GuardRequest,
        GuardStage,
        GuardVote,
    )
    from src.apps.core.runtime_control.models import RuntimeHostRecoveryOperation
    from src.apps.node_manager.models import (
        ClusterMaintenanceRun,
        MaintenancePreviewItem,
        NodeMaintenanceOperation,
        NodeMaintenancePreview,
        NodeMaintenanceWindow,
        NodeStorageOperation,
        NodeSystemManagementOperation,
    )

    return MigrationModels(
        approval_request=LegacyApprovalRequest,
        approval_reviewer=LegacyApprovalReviewer,
        guard_request=GuardRequest,
        guard_stage=GuardStage,
        guard_vote=GuardVote,
        guard_outbox=GuardOutbox,
        guard_archive=GuardArchiveLegacy,
        node_system_operation=NodeSystemManagementOperation,
        node_maintenance_operation=NodeMaintenanceOperation,
        maintenance_window=NodeMaintenanceWindow,
        maintenance_preview=NodeMaintenancePreview,
        maintenance_preview_item=MaintenancePreviewItem,
        cluster_maintenance_run=ClusterMaintenanceRun,
        node_storage_operation=NodeStorageOperation,
        host_recovery_operation=RuntimeHostRecoveryOperation,
    )


def run_legacy_approval_migration(
    *,
    dry_run: bool = False,
    models_for_migration: MigrationModels | None = None,
) -> MigrationStats:
    """执行旧审批到 Guard 的一次性迁移。

    Args:
        dry_run: 为 True 时只统计与校验，不写入任何表。
        models_for_migration: 模型集合；数据迁移传入历史模型，命令使用真实模型。

    Returns:
        本次运行的统计结果。
    """
    active_models = models_for_migration or default_migration_models()
    stats = MigrationStats()
    table_names = set(connection.introspection.table_names())
    if "core_approval_request" not in table_names or "core_approval_reviewer" not in table_names:
        return stats
    queryset = active_models.approval_request.objects.all().order_by("created_at", "uuid")
    for legacy_request in queryset.iterator():
        stats.total += 1
        with transaction.atomic():
            _migrate_single_request(
                legacy_request,
                active_models,
                dry_run=dry_run,
                stats=stats,
            )
    return stats


def _migrate_single_request(
    legacy_request: models.Model,
    active_models: MigrationModels,
    *,
    dry_run: bool,
    stats: MigrationStats,
) -> None:
    """迁移单条旧审批单。"""
    subject_type = str(legacy_request.subject_type or "")
    stats.count_subject_type(subject_type)
    reviewers = list(
        active_models.approval_reviewer.objects.filter(request_id=legacy_request.uuid)
    )
    _archive_legacy_request(
        legacy_request,
        reviewers,
        active_models,
        dry_run=dry_run,
        stats=stats,
    )
    context = _parse_pending_context(legacy_request)
    outcome = _map_legacy_request(legacy_request, context, active_models)
    if outcome.unknown_subject_type:
        stats.count_unknown_subject_type(subject_type)
        return
    if outcome.mapped is None:
        stats.count_unmapped_reason(outcome.reason or "unmapped")
        return
    stats.mapped += 1

    status = str(legacy_request.status or "")
    resumed_at = legacy_request.resumed_at
    if status == STATUS_APPROVED and resumed_at is not None:
        stats.resumed_archived += 1
        return
    guard_status = GUARD_STATUS_BY_LEGACY_STATUS.get(status)
    if guard_status is None:
        stats.terminal_archived += 1
        return

    _write_guard_request(
        legacy_request,
        reviewers,
        outcome.mapped,
        guard_status,
        active_models,
        dry_run=dry_run,
        stats=stats,
    )


def _write_guard_request(
    legacy_request: models.Model,
    reviewers: list[models.Model],
    mapped: MappedPayload,
    guard_status: str,
    active_models: MigrationModels,
    *,
    dry_run: bool,
    stats: MigrationStats,
) -> None:
    """创建（或复用）Guard 请求、阶段、投票与执行任务。"""
    requester_id = int(legacy_request.requester_id)
    idempotency_key = _legacy_idempotency_key(legacy_request)
    guard_request = active_models.guard_request.objects.filter(id=legacy_request.uuid).first()
    if guard_request is None:
        guard_request = active_models.guard_request.objects.filter(
            kind_id=mapped.kind_id,
            requester_user_id=requester_id,
            idempotency_key=idempotency_key,
        ).first()
    created = guard_request is None
    if created:
        stats.requests_created += 1
        if not dry_run:
            guard_request = _create_guard_request(
                legacy_request,
                mapped,
                guard_status,
                idempotency_key,
                active_models,
            )
    else:
        stats.requests_existing += 1

    request_pk = legacy_request.uuid if guard_request is None else guard_request.id
    stage = None
    if guard_request is not None:
        stage = active_models.guard_stage.objects.filter(
            request_id=request_pk,
            revision=1,
            index=0,
        ).first()
    if stage is None:
        stats.stages_created += 1
        if not dry_run:
            stage = _create_stage(legacy_request, guard_status, request_pk, active_models)

    _write_votes(
        legacy_request,
        reviewers,
        stage,
        active_models,
        dry_run=dry_run,
        stats=stats,
    )
    _ensure_execute_outbox(
        legacy_request,
        mapped,
        guard_status,
        guard_request,
        request_pk,
        active_models,
        dry_run=dry_run,
        stats=stats,
    )


def _create_guard_request(
    legacy_request: models.Model,
    mapped: MappedPayload,
    guard_status: str,
    idempotency_key: str,
    active_models: MigrationModels,
) -> models.Model:
    """写入 Guard 请求行，主键沿用旧审批 UUID 以对齐业务表引用。"""
    payload = normalized_payload(mapped.payload)
    decided_at = legacy_request.resolved_at if guard_status != STATUS_PENDING else None
    created_at = legacy_request.created_at or timezone.now()
    return active_models.guard_request.objects.create(
        id=legacy_request.uuid,
        kind_id=mapped.kind_id,
        requester_kind="user",
        requester_user_id=int(legacy_request.requester_id),
        scope_kind=mapped.scope_kind,
        scope_id=mapped.scope_id,
        risk=_legacy_risk(legacy_request),
        revision=1,
        payload=payload,
        payload_hash=compute_payload_hash(payload),
        policy_snapshot=_build_policy_snapshot(legacy_request),
        status=guard_status,
        current_stage=0,
        idempotency_key=idempotency_key,
        summary=mapped.summary[:255],
        created_at=created_at,
        decided_at=decided_at,
    )


def _create_stage(
    legacy_request: models.Model,
    guard_status: str,
    request_pk: uuid.UUID,
    active_models: MigrationModels,
) -> models.Model:
    """写入单阶段审批阶段行。"""
    required = max(1, int(legacy_request.required_reviewers or 1))
    created_at = legacy_request.created_at or timezone.now()
    if guard_status == STATUS_APPROVED:
        return active_models.guard_stage.objects.create(
            request_id=request_pk,
            revision=1,
            index=0,
            required=required,
            quorum="n",
            sources=[GUARD_REVIEW_SOURCE],
            status="passed",
            passed_at=legacy_request.resolved_at or created_at,
        )
    if guard_status == STATUS_PENDING:
        return active_models.guard_stage.objects.create(
            request_id=request_pk,
            revision=1,
            index=0,
            required=required,
            quorum="n",
            sources=[GUARD_REVIEW_SOURCE],
            status="active",
            activated_at=created_at,
        )
    stage_status = "rejected" if guard_status == STATUS_REJECTED else "skipped"
    return active_models.guard_stage.objects.create(
        request_id=request_pk,
        revision=1,
        index=0,
        required=required,
        quorum="n",
        sources=[GUARD_REVIEW_SOURCE],
        status=stage_status,
        activated_at=created_at,
    )


def _write_votes(
    legacy_request: models.Model,
    reviewers: list[models.Model],
    stage: models.Model | None,
    active_models: MigrationModels,
    *,
    dry_run: bool,
    stats: MigrationStats,
) -> None:
    """把旧审批人的已决结果迁移为 Guard 投票。"""
    for reviewer in reviewers:
        approved = reviewer.approved
        if approved is None:
            continue
        decision = "approve" if approved else "reject"
        existing = None
        if stage is not None:
            existing = active_models.guard_vote.objects.filter(
                stage_id=stage.id,
                user_id=int(reviewer.reviewer_id),
            ).first()
        if existing is not None:
            continue
        stats.votes_created += 1
        if dry_run:
            continue
        if stage is None:
            continue
        active_models.guard_vote.objects.create(
            stage_id=stage.id,
            user_id=int(reviewer.reviewer_id),
            decision=decision,
            note=str(reviewer.note or ""),
            basis={"source": "legacy", "legacy_request_uuid": str(legacy_request.uuid)},
            created_at=reviewer.resolved_at or timezone.now(),
        )


def _ensure_execute_outbox(
    legacy_request: models.Model,
    mapped: MappedPayload,
    guard_status: str,
    guard_request: models.Model | None,
    request_pk: uuid.UUID,
    active_models: MigrationModels,
    *,
    dry_run: bool,
    stats: MigrationStats,
) -> None:
    """为已批准但未恢复执行的旧审批单补写执行任务。"""
    if guard_status != STATUS_APPROVED:
        return
    revision = 1 if guard_request is None else int(guard_request.revision)
    effective_status = guard_status if guard_request is None else str(guard_request.status)
    if effective_status != STATUS_APPROVED:
        return
    outbox = active_models.guard_outbox.objects.filter(
        guard_id=request_pk,
        action="execute",
        revision=revision,
    ).first()
    if outbox is not None:
        return
    stats.outbox_created += 1
    if dry_run:
        return
    if guard_request is None:
        payload_hash = compute_payload_hash(normalized_payload(mapped.payload))
    else:
        payload_hash = guard_request.payload_hash
    active_models.guard_outbox.objects.create(
        guard_id=request_pk,
        kind_id=mapped.kind_id,
        action="execute",
        payload_hash=payload_hash,
        revision=revision,
        next_attempt_at=timezone.now(),
    )


def _archive_legacy_request(
    legacy_request: models.Model,
    reviewers: list[models.Model],
    active_models: MigrationModels,
    *,
    dry_run: bool,
    stats: MigrationStats,
) -> None:
    """把旧审批单无损 upsert 到 Guard 归档表。"""
    stats.archived += 1
    if dry_run:
        return
    source_id = str(legacy_request.uuid)
    payload = _archive_payload(legacy_request, reviewers)
    rows = active_models.guard_archive.objects.filter(
        source_table=LEGACY_SOURCE_TABLE,
        source_id=source_id,
    )
    if rows.exists():
        rows.update(payload=payload, note=LEGACY_ARCHIVE_NOTE)
        return
    active_models.guard_archive.objects.create(
        source_table=LEGACY_SOURCE_TABLE,
        source_id=source_id,
        payload=payload,
        note=LEGACY_ARCHIVE_NOTE,
    )


def _archive_payload(
    legacy_request: models.Model,
    reviewers: list[models.Model],
) -> JsonObject:
    """构造旧审批单的完整归档载荷。"""
    return {
        "uuid": str(legacy_request.uuid),
        "subject_type": str(legacy_request.subject_type or ""),
        "subject_id": str(legacy_request.subject_id or ""),
        "requester_id": int(legacy_request.requester_id),
        "status": str(legacy_request.status or ""),
        "reason": str(legacy_request.reason or ""),
        "danger_level": int(legacy_request.danger_level or 0),
        "required_reviewers": int(legacy_request.required_reviewers or 1),
        "self_approval_allowed": bool(legacy_request.self_approval_allowed),
        "requires_step_up": bool(legacy_request.requires_step_up),
        "ai_risk_score": legacy_request.ai_risk_score,
        "ai_explanation": str(legacy_request.ai_explanation or ""),
        "ai_risk_categories": str(legacy_request.ai_risk_categories or "[]"),
        "detection_source": str(legacy_request.detection_source or ""),
        "pending_context": str(legacy_request.pending_context or "{}"),
        "execution_task_uuid": str(legacy_request.execution_task_uuid or ""),
        "created_at": _isoformat(legacy_request.created_at),
        "resolved_at": _isoformat(legacy_request.resolved_at),
        "resolved_by_id": legacy_request.resolved_by_id,
        "resolution_note": str(legacy_request.resolution_note or ""),
        "resumed_at": _isoformat(legacy_request.resumed_at),
        "reviewers": [
            {
                "reviewer_id": int(reviewer.reviewer_id),
                "approved": reviewer.approved,
                "note": str(reviewer.note or ""),
                "resolved_at": _isoformat(reviewer.resolved_at),
            }
            for reviewer in reviewers
        ],
        "archived_at": timezone.now().isoformat(),
    }


def _map_legacy_request(
    legacy_request: models.Model,
    context: JsonObject,
    active_models: MigrationModels,
) -> MappingOutcome:
    """按 subject_type 生成 Guard payload。"""
    subject_type = str(legacy_request.subject_type or "")
    if subject_type == SUBJECT_CLUSTER_COMMAND:
        return _map_cluster_command(legacy_request, context)
    if subject_type == SUBJECT_NODE_SYSTEM_MANAGEMENT:
        return _map_node_system_management(legacy_request, context, active_models)
    if subject_type == SUBJECT_NODE_MAINTENANCE:
        return _map_node_maintenance(legacy_request, context, active_models)
    if subject_type == SUBJECT_NODE_MAINTENANCE_WINDOW:
        return _map_node_maintenance_window(legacy_request, context, active_models)
    if subject_type == SUBJECT_NODE_MAINTENANCE_PREVIEW:
        return _map_node_maintenance_preview(legacy_request, context, active_models)
    if subject_type == SUBJECT_CLUSTER_MAINTENANCE_RUN:
        return _map_cluster_maintenance_run(legacy_request, context, active_models)
    if subject_type == SUBJECT_NODE_STORAGE_OPERATION:
        return _map_node_storage_operation(legacy_request, context, active_models)
    if subject_type == SUBJECT_RUNTIME_HOST_FORCE_RELEASE:
        return _map_runtime_host_force_release(legacy_request, context, active_models)
    if subject_type == SUBJECT_PLUGIN_DELEGATED_OPERATION:
        return _map_plugin_delegated_operation(legacy_request, context)
    return MappingOutcome(mapped=None, unknown_subject_type=True)


def _map_cluster_command(
    legacy_request: models.Model,
    context: JsonObject,
) -> MappingOutcome:
    """映射集群命令审批。"""
    shell = _text(context.get("shell"))
    group_id = _integer(context.get("group_id"))
    task_uuid = _uuid_text(context.get("task_uuid")) or _uuid_text(
        legacy_request.execution_task_uuid
    )
    if not shell:
        return MappingOutcome(mapped=None, reason="cluster_command_missing_shell")
    if group_id is None:
        return MappingOutcome(mapped=None, reason="cluster_command_missing_group_id")
    if not task_uuid:
        return MappingOutcome(mapped=None, reason="cluster_command_missing_task_uuid")
    node_uuids = _text_list(context.get("node_uuids"))
    if node_uuids is None:
        return MappingOutcome(mapped=None, reason="cluster_command_invalid_node_uuids")
    source = _text(context.get("source")) or "manual"
    payload: JsonObject = {
        "shell": shell,
        "group_id": group_id,
        "task_uuid": task_uuid,
        "node_uuids": node_uuids,
        "source": source,
    }
    compact_shell = " ".join(shell.split())
    return MappingOutcome(
        mapped=MappedPayload(
            kind_id=KIND_CLUSTER_COMMAND,
            payload=payload,
            scope_kind="group",
            scope_id=str(group_id),
            summary=f"在集群执行命令：{compact_shell[:160]}",
        )
    )


def _map_node_system_management(
    legacy_request: models.Model,
    context: JsonObject,
    active_models: MigrationModels,
) -> MappingOutcome:
    """映射节点系统管理审批。"""
    operation_id = _uuid_text(context.get("operation_id")) or _uuid_text(
        legacy_request.subject_id
    )
    if not operation_id:
        return MappingOutcome(mapped=None, reason="node_system_management_missing_operation_id")
    operation = _fetch_operation(
        active_models.node_system_operation,
        field="operation_id",
        value=operation_id,
    )
    if operation is None:
        return MappingOutcome(mapped=None, reason="node_system_management_operation_not_found")
    node_uuid = str(operation.node_id or "")
    domain = str(operation.domain or "")
    operation_name = str(operation.operation or "")
    if not node_uuid or not domain or not operation_name:
        return MappingOutcome(mapped=None, reason="node_system_management_missing_fields")
    request_payload = operation.request_payload
    raw_payload: JsonObject = request_payload if isinstance(request_payload, dict) else {}
    raw_service_ids = raw_payload.get("service_ids")
    service_ids = [str(item) for item in raw_service_ids] if isinstance(raw_service_ids, list) else []
    rule = raw_payload.get("rule")
    payload: JsonObject = {
        "node_uuid": node_uuid,
        "operation_id": str(operation.operation_id),
        "domain": domain,
        "operation": operation_name,
        "resource_id": str(operation.resource_id or ""),
        "service_ids": service_ids,
        "rule": rule if isinstance(rule, dict) else None,
    }
    return MappingOutcome(
        mapped=MappedPayload(
            kind_id=KIND_NODE_SYSTEM_MANAGE,
            payload=payload,
            scope_kind="node",
            scope_id=node_uuid,
            summary=f"节点系统管理：{domain}/{operation_name}"[:160],
        )
    )


def _map_node_maintenance(
    legacy_request: models.Model,
    context: JsonObject,
    active_models: MigrationModels,
) -> MappingOutcome:
    """映射节点系统维护任务审批。"""
    operation_id = _uuid_text(context.get("operation_id")) or _uuid_text(
        legacy_request.subject_id
    )
    if not operation_id:
        return MappingOutcome(mapped=None, reason="node_maintenance_missing_operation_id")
    operation = _fetch_operation(
        active_models.node_maintenance_operation,
        field="operation_id",
        value=operation_id,
    )
    if operation is None:
        return MappingOutcome(mapped=None, reason="node_maintenance_operation_not_found")
    node_uuid = str(operation.node_id or "")
    operation_name = str(operation.operation or "")
    if not node_uuid or not operation_name:
        return MappingOutcome(mapped=None, reason="node_maintenance_missing_fields")
    payload: JsonObject = {
        "operation_id": str(operation.operation_id),
        "node_uuid": node_uuid,
        "operation": operation_name,
    }
    return MappingOutcome(
        mapped=MappedPayload(
            kind_id=KIND_NODE_MAINTENANCE_WINDOW,
            payload=payload,
            scope_kind="node",
            scope_id=node_uuid,
            summary=f"节点系统维护：{operation_name}"[:160],
        )
    )


def _map_node_maintenance_preview(
    legacy_request: models.Model,
    context: JsonObject,
    active_models: MigrationModels,
) -> MappingOutcome:
    """映射节点维护预览执行审批。"""
    preview_id = _uuid_text(context.get("preview_id")) or _uuid_text(
        legacy_request.subject_id
    )
    if not preview_id:
        return MappingOutcome(mapped=None, reason="node_maintenance_preview_missing_preview_id")
    preview = _fetch_operation(
        active_models.maintenance_preview,
        field="preview_id",
        value=preview_id,
    )
    if preview is None:
        return MappingOutcome(mapped=None, reason="node_maintenance_preview_not_found")
    node_uuid = str(preview.node_id or "")
    snapshot_sha256 = str(preview.snapshot_sha256 or "")
    execution_request_id = str(preview.execution_request_id or "")
    if not node_uuid or not snapshot_sha256 or not execution_request_id:
        return MappingOutcome(mapped=None, reason="node_maintenance_preview_missing_fields")
    volume_deletion = False
    if str(preview.kind or "") == "docker_space":
        selected = preview.selected_resource_ids
        selected_ids = (
            [str(item) for item in selected if isinstance(item, str)]
            if isinstance(selected, list)
            else []
        )
        if selected_ids:
            if active_models.maintenance_preview_item is None:
                return MappingOutcome(
                    mapped=None,
                    reason="node_maintenance_preview_items_unavailable",
                )
            try:
                volume_deletion = active_models.maintenance_preview_item.objects.filter(
                    preview_id=preview.preview_id,
                    resource_type="volume",
                    resource_id__in=selected_ids,
                ).exists()
            except DatabaseError:
                return MappingOutcome(
                    mapped=None,
                    reason="node_maintenance_preview_items_unavailable",
                )
    payload: JsonObject = {
        "preview_id": str(preview.preview_id),
        "node_uuid": node_uuid,
        "snapshot_sha256": snapshot_sha256,
        "volume_deletion": volume_deletion,
        "execution_request_id": execution_request_id,
    }
    return MappingOutcome(
        mapped=MappedPayload(
            kind_id=KIND_NODE_MAINTENANCE_PREVIEW_APPLY,
            payload=payload,
            scope_kind="node",
            scope_id=node_uuid,
            summary=f"节点维护预览执行：{preview_id}"[:160],
        )
    )


def _map_cluster_maintenance_run(
    legacy_request: models.Model,
    context: JsonObject,
    active_models: MigrationModels,
) -> MappingOutcome:
    """映射集群滚动维护审批。"""
    run_id = _uuid_text(context.get("run_id")) or _uuid_text(legacy_request.subject_id)
    if not run_id:
        return MappingOutcome(mapped=None, reason="cluster_maintenance_run_missing_run_id")
    run = _fetch_operation(
        active_models.cluster_maintenance_run,
        field="run_id",
        value=run_id,
    )
    if run is None:
        return MappingOutcome(mapped=None, reason="cluster_maintenance_run_not_found")
    action_type = str(run.action_type or "")
    target_snapshot = run.target_snapshot
    if not action_type or not isinstance(target_snapshot, list):
        return MappingOutcome(mapped=None, reason="cluster_maintenance_run_missing_fields")
    node_uuids: list[str] = []
    for item in target_snapshot:
        if not isinstance(item, dict):
            return MappingOutcome(mapped=None, reason="cluster_maintenance_run_invalid_targets")
        node_uuid = _uuid_text(item.get("node_uuid"))
        if not node_uuid:
            return MappingOutcome(mapped=None, reason="cluster_maintenance_run_invalid_targets")
        node_uuids.append(node_uuid)
    if not node_uuids:
        return MappingOutcome(mapped=None, reason="cluster_maintenance_run_empty_targets")
    action_snapshot = run.action_snapshot if isinstance(run.action_snapshot, dict) else {}
    payload: JsonObject = {
        "run_id": str(run.run_id),
        "action_type": action_type,
        "node_uuids": node_uuids,
        "volume_deletion": bool(action_snapshot.get("volume_deletion")),
    }
    return MappingOutcome(
        mapped=MappedPayload(
            kind_id=KIND_CLUSTER_MAINTENANCE_RUN,
            payload=payload,
            scope_kind="system",
            scope_id="cluster_maintenance",
            summary=f"集群滚动维护：{action_type}"[:160],
        )
    )


def _map_node_storage_operation(
    legacy_request: models.Model,
    context: JsonObject,
    active_models: MigrationModels,
) -> MappingOutcome:
    """映射节点磁盘受控操作审批。"""
    operation_id = _uuid_text(context.get("operation_id")) or _uuid_text(
        legacy_request.subject_id
    )
    if not operation_id:
        return MappingOutcome(mapped=None, reason="node_storage_operation_missing_operation_id")
    operation = _fetch_operation(
        active_models.node_storage_operation,
        field="operation_id",
        value=operation_id,
    )
    if operation is None:
        return MappingOutcome(mapped=None, reason="node_storage_operation_not_found")
    node_uuid = str(operation.node_id or "")
    operation_name = str(operation.operation or "")
    if not node_uuid or not operation_name:
        return MappingOutcome(mapped=None, reason="node_storage_operation_missing_fields")
    preview = operation.preview if isinstance(operation.preview, dict) else {}
    device = preview.get("device") if isinstance(preview.get("device"), dict) else {}
    data_at_risk_bytes = _integer(preview.get("data_at_risk_bytes"))
    if data_at_risk_bytes is None or data_at_risk_bytes < 0:
        data_at_risk_bytes = 0
    payload: JsonObject = {
        "operation_id": str(operation.operation_id),
        "node_uuid": node_uuid,
        "operation": operation_name,
        "tier": str(operation.tier or ""),
        "target_fingerprint": str(operation.target_fingerprint or ""),
        "execution_digest": str(operation.step_up_request_digest or ""),
        "device_model": str(device.get("model") or ""),
        "device_path": str(device.get("device_path") or ""),
        "data_at_risk_bytes": data_at_risk_bytes,
    }
    return MappingOutcome(
        mapped=MappedPayload(
            kind_id=KIND_NODE_STORAGE_OPERATE,
            payload=payload,
            scope_kind="node",
            scope_id=node_uuid,
            summary=f"节点存储操作：{operation_name} {payload['target_fingerprint']}"[:160],
        )
    )


def _map_plugin_delegated_operation(
    legacy_request: models.Model,
    context: JsonObject,
) -> MappingOutcome:
    """映射插件委托执行审批；绑定信息不完整时失败关闭。"""
    execution_task_uuid = str(legacy_request.execution_task_uuid or "").strip()
    requester_id = int(legacy_request.requester_id)
    if not execution_task_uuid or requester_id <= 0:
        return MappingOutcome(mapped=None, reason="plugin_delegated_missing_identity")
    if _integer(context.get("schema")) != PLUGIN_DELEGATION_SCHEMA:
        return MappingOutcome(mapped=None, reason="plugin_delegated_invalid_schema")
    if _text(context.get("kind")) != PLUGIN_DELEGATION_SUBJECT_TYPE:
        return MappingOutcome(mapped=None, reason="plugin_delegated_invalid_kind")
    if _integer(context.get("final_user_id")) != requester_id:
        return MappingOutcome(mapped=None, reason="plugin_delegated_requester_mismatch")
    if _text(context.get("execution_task_uuid")) != execution_task_uuid:
        return MappingOutcome(mapped=None, reason="plugin_delegated_task_mismatch")
    caller_plugin_id = _text(context.get("caller_plugin_id"))
    plugin_id = _text(context.get("target_plugin_id"))
    operation_id = _text(context.get("operation_id"))
    hook_name = _text(context.get("hook_name"))
    system_service = _text(context.get("system_service"))
    system_operation = _text(context.get("system_operation"))
    payload_digest = _text(context.get("hook_payload_digest"))
    if not all(
        (
            caller_plugin_id,
            plugin_id,
            operation_id,
            hook_name,
            system_service,
            system_operation,
        )
    ):
        return MappingOutcome(mapped=None, reason="plugin_delegated_missing_binding")
    if not _is_sha256_hex(payload_digest):
        return MappingOutcome(mapped=None, reason="plugin_delegated_invalid_digest")
    payload: JsonObject = {
        "execution_task_uuid": execution_task_uuid,
        "plugin_id": plugin_id,
        "kind": PLUGIN_DELEGATION_SUBJECT_TYPE,
        "schema": PLUGIN_DELEGATION_SCHEMA,
        "hook": hook_name,
        "system_service": system_service,
        "system_operation": system_operation,
        "payload_digest": payload_digest,
        "requester_user_id": requester_id,
        "schema_payload": dict(context),
    }
    return MappingOutcome(
        mapped=MappedPayload(
            kind_id=KIND_PLUGIN_DELEGATED_EXECUTE,
            payload=payload,
            scope_kind="system",
            scope_id="plugin",
            summary=f"插件委托：{plugin_id} {system_service}.{system_operation}"[:160],
        )
    )


def _map_node_maintenance_window(
    legacy_request: models.Model,
    context: JsonObject,
    active_models: MigrationModels,
) -> MappingOutcome:
    """映射节点维护模式审批。"""
    window_id = _uuid_text(context.get("window_id")) or _uuid_text(
        legacy_request.subject_id
    )
    if not window_id:
        return MappingOutcome(mapped=None, reason="node_maintenance_window_missing_window_id")
    window = _fetch_operation(
        active_models.maintenance_window,
        field="window_id",
        value=window_id,
    )
    if window is None:
        return MappingOutcome(mapped=None, reason="node_maintenance_window_not_found")
    node_uuid = str(window.node_id or "")
    if not node_uuid:
        return MappingOutcome(mapped=None, reason="node_maintenance_window_missing_node")
    reason_text = str(window.reason or "")
    payload: JsonObject = {
        "window_id": str(window.window_id),
        "node_uuid": node_uuid,
        "reason": reason_text,
        "task_strategy": str(window.task_strategy or ""),
        "expires_at": _isoformat(window.expires_at) or "",
    }
    return MappingOutcome(
        mapped=MappedPayload(
            kind_id=KIND_NODE_MAINTENANCE_ENTER,
            payload=payload,
            scope_kind="node",
            scope_id=node_uuid,
            summary=f"节点维护模式：{reason_text}"[:160],
        )
    )


def _map_runtime_host_force_release(
    legacy_request: models.Model,
    context: JsonObject,
    active_models: MigrationModels,
) -> MappingOutcome:
    """映射 Runtime Host 强制释放审批。"""
    operation_id = _uuid_text(context.get("operation_id")) or _uuid_text(
        legacy_request.subject_id
    )
    if not operation_id:
        return MappingOutcome(mapped=None, reason="runtime_force_release_missing_operation_id")
    operation = _fetch_operation(
        active_models.host_recovery_operation,
        field="id",
        value=operation_id,
    )
    if operation is None:
        return MappingOutcome(mapped=None, reason="runtime_force_release_operation_not_found")
    host_id = str(operation.host_id or "")
    host_instance_id = str(operation.host_instance_id or "")
    if not host_id or not host_instance_id:
        return MappingOutcome(mapped=None, reason="runtime_force_release_missing_fields")
    reason_text = str(operation.reason or "")
    payload: JsonObject = {
        "operation_id": str(operation.id),
        "host_id": host_id,
        "host_instance_id": host_instance_id,
        "reason": reason_text,
    }
    return MappingOutcome(
        mapped=MappedPayload(
            kind_id=KIND_RUNTIME_HOST_FORCE_RELEASE,
            payload=payload,
            scope_kind="system",
            scope_id="runtime",
            summary=f"强制释放 Runtime Host：{host_id}"[:160],
        )
    )


def _fetch_operation(
    model: type[models.Model] | None,
    *,
    field: str,
    value: str,
) -> models.Model | None:
    """按字段查询业务对象；模型或表不可用时返回 None。"""
    if model is None:
        return None
    if field == "operation_id":
        queryset = model.objects.filter(operation_id=value)
    elif field == "window_id":
        queryset = model.objects.filter(window_id=value)
    elif field == "preview_id":
        queryset = model.objects.filter(preview_id=value)
    elif field == "run_id":
        queryset = model.objects.filter(run_id=value)
    elif field == "id":
        queryset = model.objects.filter(id=value)
    else:
        return None
    try:
        return queryset.first()
    except (DatabaseError, ValueError):
        return None


def _parse_pending_context(legacy_request: models.Model) -> JsonObject:
    """解析旧审批的 pending_context（非法内容按空对象处理）。"""
    raw = legacy_request.pending_context
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed: object = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {str(key): value for key, value in parsed.items()}


def _legacy_idempotency_key(legacy_request: models.Model) -> str:
    """生成稳定幂等键：优先复用旧执行任务 UUID。"""
    execution_task_uuid = str(legacy_request.execution_task_uuid or "").strip()
    token = execution_task_uuid or str(legacy_request.uuid)
    return f"legacy:{token}"


def _legacy_risk(legacy_request: models.Model) -> int:
    """把旧危险等级收敛到 Guard 风险范围。"""
    try:
        level = int(legacy_request.danger_level or 0)
    except (TypeError, ValueError):
        level = 0
    return max(0, min(4, level))


def _build_policy_snapshot(legacy_request: models.Model) -> JsonObject:
    """按旧审批参数生成单阶段策略快照。"""
    required = max(1, int(legacy_request.required_reviewers or 1))
    return {
        "outcome": "approval",
        "confirm_strength": "click",
        "step_up_required": bool(legacy_request.requires_step_up),
        "cooldown_seconds": 0,
        "stages": [
            {
                "sources": [GUARD_REVIEW_SOURCE],
                "quorum": "n",
                "required": required,
            }
        ],
        "degrade": "full",
        "break_glass": True,
        "grantable": True,
        "allow_self_approval": bool(legacy_request.self_approval_allowed),
        "transfer": "readonly_ok",
        "remind_after_hours": None,
        "escalate_after_hours": None,
        "escalate_to": [],
    }


def _text(value: object) -> str:
    """把输入收敛为去除首尾空白的字符串。"""
    if not isinstance(value, str):
        return ""
    return value.strip()


def _integer(value: object) -> int | None:
    """把输入收敛为整数，非法值返回 None。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _text_list(value: object) -> list[str] | None:
    """把输入收敛为字符串列表；缺失为空列表，类型非法返回 None。"""
    if value is None:
        return []
    if not isinstance(value, list):
        return None
    result: list[str] = []
    for item in value:
        if not isinstance(item, str):
            return None
        result.append(item)
    return result


def _is_sha256_hex(value: str) -> bool:
    """判断字符串是否为小写 SHA-256 十六进制摘要。"""
    return len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _uuid_text(value: object) -> str:
    """把输入收敛为规范 UUID 字符串，非法值返回空串。"""
    if isinstance(value, uuid.UUID):
        return str(value)
    if not isinstance(value, str):
        return ""
    try:
        return str(uuid.UUID(value.strip()))
    except (TypeError, ValueError):
        return ""


def _isoformat(value: object) -> str | None:
    """把时间值序列化为 ISO 8601 字符串。"""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


class Command(BaseCommand):
    """把旧审批单迁移到 Guard 审批内核。"""

    help = "把旧 core_approval 审批单一次性迁移到 Guard 审批内核"

    def add_arguments(self, parser: ArgumentParser) -> None:
        """注册命令行参数。"""
        parser.add_argument("--dry-run", action="store_true", help="只统计不写入")

    def handle(self, *args: object, **options: object) -> None:
        """执行迁移并输出统计。"""
        dry_run = bool(options.get("dry_run"))
        stats = run_legacy_approval_migration(dry_run=dry_run)
        self.stdout.write(
            self.style.SUCCESS(f"旧审批迁移完成（dry_run={dry_run}）")
        )
        for line in _stats_lines(stats):
            self.stdout.write(f"  {line}")


def _stats_lines(stats: MigrationStats) -> list[str]:
    """把统计结果格式化为输出行。"""
    lines = [
        f"legacy.total: {stats.total}",
        f"legacy.mapped: {stats.mapped}",
        f"legacy.unmapped: {stats.unmapped}",
        f"legacy.unknown: {stats.unknown_subject_type}",
        f"legacy.resumed_archived: {stats.resumed_archived}",
        f"legacy.terminal_archived: {stats.terminal_archived}",
        f"guard.request.created: {stats.requests_created}",
        f"guard.request.existing: {stats.requests_existing}",
        f"guard.stage.created: {stats.stages_created}",
        f"guard.vote.created: {stats.votes_created}",
        f"guard.outbox.created: {stats.outbox_created}",
        f"guard.archive.upserted: {stats.archived}",
    ]
    for subject_type, count in sorted(stats.unknown_subject_types.items()):
        lines.append(f"legacy.unknown.{subject_type}: {count}")
    for reason, count in sorted(stats.unmapped_reasons.items()):
        lines.append(f"legacy.unmapped.{reason}: {count}")
    return lines
