"""旧审批到 Guard 一次性迁移测试。"""
from __future__ import annotations

import io
import json
import uuid
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.db import models
from django.utils import timezone

from src.apps.core.guard.legacy_models import (
    LegacyApprovalRequest as ApprovalRequest,
    LegacyApprovalReviewer as ApprovalReviewer,
)
from src.apps.core.guard.canonical import payload_hash
from src.apps.core.guard.management.commands.migrate_legacy_approvals import (
    run_legacy_approval_migration,
)
from src.apps.core.guard.models import (
    GuardArchiveLegacy,
    GuardOutbox,
    GuardRequest,
    GuardStage,
    GuardVote,
)

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("legacy_approval_tables"),
]


def _cluster_payload(*, task_uuid: str | None = None) -> tuple[dict[str, object], str]:
    """构造集群命令旧审批上下文。"""
    resolved_task_uuid = task_uuid or str(uuid.uuid4())
    return (
        {
            "shell": "systemctl restart nginx",
            "group_id": 42,
            "task_uuid": resolved_task_uuid,
            "node_uuids": [str(uuid.uuid4())],
            "source": "manual",
        },
        resolved_task_uuid,
    )


def _legacy_request(**overrides: object) -> ApprovalRequest:
    """创建一条旧审批单。"""
    defaults: dict[str, object] = {
        "uuid": uuid.uuid4(),
        "subject_type": "cluster_command",
        "subject_id": str(uuid.uuid4()),
        "requester_id": 1,
        "status": "pending",
        "required_reviewers": 1,
        "pending_context": "{}",
        "created_at": timezone.now(),
    }
    defaults.update(overrides)
    return ApprovalRequest.objects.create(**defaults)


def _reviewer(request: ApprovalRequest, reviewer_id: int, approved: bool | None = None) -> ApprovalReviewer:
    """创建一条旧审批人记录。"""
    return ApprovalReviewer.objects.create(
        request=request,
        reviewer_id=reviewer_id,
        approved=approved,
        note="legacy review",
        resolved_at=timezone.now() if approved is not None else None,
    )


def _create_node(name: str) -> models.Model:
    """创建一个节点。"""
    from src.apps.node_manager.models import Node

    node_uuid = uuid.uuid4()
    return Node.objects.create(
        uuid=node_uuid,
        name=name,
        token_hash=f"hash-{node_uuid.hex}",
        token_salt=f"salt-{node_uuid.hex}",
    )


def test_pending_cluster_command_maps_to_pending_guard_request() -> None:
    """待审集群命令映射为 pending Guard 请求并迁移审批人。"""
    context, task_uuid = _cluster_payload()
    context["ignored"] = "should-not-be-copied"
    request = _legacy_request(
        subject_type="cluster_command",
        subject_id="42",
        requester_id=7,
        status="pending",
        required_reviewers=2,
        pending_context=json.dumps(context),
        execution_task_uuid=task_uuid,
    )
    _reviewer(request, 2, approved=True)
    _reviewer(request, 3, approved=None)

    stdout = io.StringIO()
    call_command("migrate_legacy_approvals", verbosity=0, stdout=stdout)

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.kind_id == "cluster.command.execute"
    assert guard.status == "pending"
    assert guard.requester_user_id == 7
    assert guard.scope_kind == "group"
    assert guard.scope_id == "42"
    assert guard.idempotency_key == f"legacy:{task_uuid}"
    expected_payload = {
        "shell": context["shell"],
        "group_id": context["group_id"],
        "task_uuid": task_uuid,
        "node_uuids": context["node_uuids"],
        "source": "manual",
    }
    assert guard.payload == expected_payload
    assert "ignored" not in guard.payload
    assert guard.payload_hash == payload_hash(expected_payload)
    stage_config = guard.policy_snapshot["stages"][0]
    assert stage_config["required"] == 2
    assert stage_config["quorum"] == "n"
    assert stage_config["sources"] == [{"kind": "permission", "value": "guard.review"}]

    stage = GuardStage.objects.get(request_id=request.uuid)
    assert stage.revision == 1
    assert stage.index == 0
    assert stage.required == 2
    assert stage.quorum == "n"
    assert stage.status == "active"
    votes = {vote.user_id: vote.decision for vote in stage.votes.all()}
    assert votes == {2: "approve"}

    archive = GuardArchiveLegacy.objects.get(
        source_table="core_approval_request",
        source_id=str(request.uuid),
    )
    assert archive.payload["subject_type"] == "cluster_command"
    assert archive.payload["pending_context"] == json.dumps(context)
    assert archive.payload["reviewers"][0]["reviewer_id"] == 2
    assert GuardOutbox.objects.count() == 0
    assert "legacy.mapped: 1" in stdout.getvalue()


def test_approved_unresumed_enqueues_execute() -> None:
    """已批准且未恢复的旧审批单迁移为 approved 并写入执行任务。"""
    context, task_uuid = _cluster_payload()
    request = _legacy_request(
        status="approved",
        required_reviewers=1,
        pending_context=json.dumps(context),
        execution_task_uuid=task_uuid,
        resolved_at=timezone.now(),
    )
    _reviewer(request, 5, approved=True)

    call_command("migrate_legacy_approvals", verbosity=0, stdout=io.StringIO())

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.status == "approved"
    assert guard.decided_at is not None
    stage = GuardStage.objects.get(request_id=request.uuid)
    assert stage.status == "passed"
    outbox = GuardOutbox.objects.get(guard_id=request.uuid, action="execute")
    assert outbox.kind_id == "cluster.command.execute"
    assert outbox.payload_hash == guard.payload_hash
    assert outbox.revision == 1


def test_resumed_approval_is_archived_without_guard_request() -> None:
    """已恢复执行的旧审批单只归档，不再生成 Guard 请求。"""
    context, task_uuid = _cluster_payload()
    request = _legacy_request(
        status="approved",
        pending_context=json.dumps(context),
        execution_task_uuid=task_uuid,
        resolved_at=timezone.now(),
        resumed_at=timezone.now(),
    )

    call_command("migrate_legacy_approvals", verbosity=0, stdout=io.StringIO())

    assert not GuardRequest.objects.filter(id=request.uuid).exists()
    assert GuardOutbox.objects.count() == 0
    archive = GuardArchiveLegacy.objects.get(
        source_table="core_approval_request",
        source_id=str(request.uuid),
    )
    assert archive.payload["resumed_at"] is not None


def test_unmapped_and_unknown_rows_are_archived() -> None:
    """字段缺失与未知 subject_type 的行只归档并分别统计。"""
    unmapped = _legacy_request(
        subject_type="cluster_command",
        pending_context=json.dumps({"group_id": 42}),
    )
    unknown = _legacy_request(subject_type="playbook_run", pending_context="{}")

    stats = run_legacy_approval_migration()

    assert stats.total == 2
    assert stats.mapped == 0
    assert stats.unmapped == 1
    assert stats.unknown_subject_type == 1
    assert stats.archived == 2
    assert stats.unmapped_reasons["cluster_command_missing_shell"] == 1
    assert stats.unknown_subject_types["playbook_run"] == 1
    assert not GuardRequest.objects.exists()
    assert GuardArchiveLegacy.objects.filter(source_id=str(unmapped.uuid)).exists()
    assert GuardArchiveLegacy.objects.filter(source_id=str(unknown.uuid)).exists()


def test_rejected_legacy_request_migrates_history_without_outbox() -> None:
    """已拒绝的旧审批单迁移为历史请求并保留拒绝投票。"""
    context, task_uuid = _cluster_payload()
    request = _legacy_request(
        status="rejected",
        pending_context=json.dumps(context),
        execution_task_uuid=task_uuid,
        resolved_at=timezone.now(),
        resolution_note="不合规命令",
    )
    _reviewer(request, 6, approved=False)

    run_legacy_approval_migration()

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.status == "rejected"
    assert guard.decided_at is not None
    stage = GuardStage.objects.get(request_id=request.uuid)
    assert stage.status == "rejected"
    vote = GuardVote.objects.get(stage=stage, user_id=6)
    assert vote.decision == "reject"
    assert GuardOutbox.objects.count() == 0
    assert GuardArchiveLegacy.objects.filter(source_id=str(request.uuid)).exists()


def test_repeated_execution_is_idempotent() -> None:
    """重复执行不会重复创建 Guard 请求、阶段、投票或归档。"""
    context, task_uuid = _cluster_payload()
    request = _legacy_request(
        required_reviewers=1,
        pending_context=json.dumps(context),
        execution_task_uuid=task_uuid,
    )
    _reviewer(request, 9, approved=True)

    first = run_legacy_approval_migration()
    second = run_legacy_approval_migration()

    assert first.requests_created == 1
    assert first.stages_created == 1
    assert first.votes_created == 1
    assert first.archived == 1
    assert second.requests_created == 0
    assert second.requests_existing == 1
    assert second.stages_created == 0
    assert second.votes_created == 0
    assert second.outbox_created == 0
    assert second.archived == 1
    assert GuardRequest.objects.count() == 1
    assert GuardStage.objects.count() == 1
    assert GuardVote.objects.count() == 1
    assert GuardArchiveLegacy.objects.count() == 1


def test_dry_run_does_not_write() -> None:
    """dry-run 只统计，不写任何 Guard 表。"""
    context, task_uuid = _cluster_payload()
    request = _legacy_request(
        status="approved",
        required_reviewers=1,
        pending_context=json.dumps(context),
        execution_task_uuid=task_uuid,
        resolved_at=timezone.now(),
    )
    _reviewer(request, 4, approved=True)

    stdout = io.StringIO()
    call_command("migrate_legacy_approvals", "--dry-run", verbosity=0, stdout=stdout)

    assert "dry_run=True" in stdout.getvalue()
    assert ApprovalRequest.objects.filter(uuid=request.uuid).exists()
    assert not GuardRequest.objects.exists()
    assert not GuardStage.objects.exists()
    assert not GuardVote.objects.exists()
    assert not GuardOutbox.objects.exists()
    assert not GuardArchiveLegacy.objects.exists()

    stats = run_legacy_approval_migration(dry_run=True)
    assert stats.mapped == 1
    assert stats.requests_created == 1
    assert stats.stages_created == 1
    assert stats.votes_created == 1
    assert stats.outbox_created == 1
    assert stats.archived == 1
    assert not GuardRequest.objects.exists()


def test_node_system_management_mapping() -> None:
    """节点系统管理审批按 operation_id 还原 Guard payload。"""
    from src.apps.node_manager.models import NodeSystemManagementOperation

    node = _create_node(f"legacy-sysmgmt-{uuid.uuid4().hex[:8]}")
    operation = NodeSystemManagementOperation.objects.create(
        node=node,
        idempotency_key=f"legacy-sysmgmt-{uuid.uuid4().hex}",
        domain="service",
        operation="restart_service",
        resource_id="nginx",
        request_payload={"service_ids": ["nginx"], "rule": {"source": "legacy"}},
        status=NodeSystemManagementOperation.Status.WAITING_APPROVAL,
    )
    request = _legacy_request(
        subject_type="node_system_management",
        subject_id=str(operation.operation_id),
        status="pending",
        pending_context="{}",
    )

    run_legacy_approval_migration()

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.kind_id == "node.system.manage"
    assert guard.scope_kind == "node"
    assert guard.scope_id == str(node.uuid)
    assert guard.payload == {
        "node_uuid": str(node.uuid),
        "operation_id": str(operation.operation_id),
        "domain": "service",
        "operation": "restart_service",
        "resource_id": "nginx",
        "service_ids": ["nginx"],
        "rule": {"source": "legacy"},
    }


def test_node_maintenance_window_mapping() -> None:
    """节点维护模式审批按 window_id 还原 Guard payload。"""
    from src.apps.node_manager.models import NodeMaintenanceWindow

    node = _create_node(f"legacy-window-{uuid.uuid4().hex[:8]}")
    window = NodeMaintenanceWindow.objects.create(
        node=node,
        idempotency_key=f"legacy-window-{uuid.uuid4().hex}",
        reason="计划维护",
        task_strategy="drain",
        expires_at=timezone.now() + timedelta(hours=2),
        status=NodeMaintenanceWindow.Status.WAITING_APPROVAL,
    )
    request = _legacy_request(
        subject_type="node_maintenance_window",
        subject_id=str(window.window_id),
        status="pending",
        pending_context="{}",
    )

    run_legacy_approval_migration()

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.kind_id == "node.maintenance.enter"
    assert guard.scope_kind == "node"
    assert guard.scope_id == str(node.uuid)
    assert guard.payload["window_id"] == str(window.window_id)
    assert guard.payload["node_uuid"] == str(node.uuid)
    assert guard.payload["reason"] == "计划维护"
    assert guard.payload["task_strategy"] == "drain"
    assert guard.payload["expires_at"]


def test_node_maintenance_mapping() -> None:
    """节点系统维护任务审批按 operation_id 还原 Guard payload。"""
    from src.apps.node_manager.models import NodeMaintenanceOperation

    node = _create_node(f"legacy-maint-{uuid.uuid4().hex[:8]}")
    operation = NodeMaintenanceOperation.objects.create(
        node=node,
        idempotency_key=f"legacy-maint-{uuid.uuid4().hex}",
        operation="install_packages",
        risk_level="high",
        status=NodeMaintenanceOperation.Status.WAITING_APPROVAL,
    )
    request = _legacy_request(
        subject_type="node_maintenance",
        subject_id=str(operation.operation_id),
        status="pending",
        pending_context="{}",
    )

    run_legacy_approval_migration()

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.kind_id == "node.maintenance.window"
    assert guard.scope_kind == "node"
    assert guard.scope_id == str(node.uuid)
    assert guard.payload == {
        "operation_id": str(operation.operation_id),
        "node_uuid": str(node.uuid),
        "operation": "install_packages",
    }


def test_node_maintenance_preview_mapping() -> None:
    """节点维护预览审批按 preview_id 还原 Guard payload。"""
    from src.apps.node_manager.models import (
        MaintenancePreviewItem,
        NodeMaintenancePreview,
    )

    node = _create_node(f"legacy-preview-{uuid.uuid4().hex[:8]}")
    preview = NodeMaintenancePreview.objects.create(
        node=node,
        request_id=uuid.uuid4(),
        kind="docker_space",
        status=NodeMaintenancePreview.Status.WAITING_APPROVAL,
        snapshot_sha256="a" * 64,
        execution_request_id=uuid.uuid4(),
        selected_resource_ids=["vol-1"],
        expires_at=timezone.now() + timedelta(hours=1),
    )
    MaintenancePreviewItem.objects.create(
        preview=preview,
        resource_type="volume",
        resource_id="vol-1",
        size_bytes=1024,
    )
    request = _legacy_request(
        subject_type="node_maintenance_preview",
        subject_id=str(preview.preview_id),
        status="pending",
        pending_context="{}",
    )

    run_legacy_approval_migration()

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.kind_id == "node.maintenance.preview_apply"
    assert guard.scope_kind == "node"
    assert guard.scope_id == str(node.uuid)
    assert guard.payload == {
        "preview_id": str(preview.preview_id),
        "node_uuid": str(node.uuid),
        "snapshot_sha256": "a" * 64,
        "volume_deletion": True,
        "execution_request_id": str(preview.execution_request_id),
    }


def test_cluster_maintenance_run_mapping() -> None:
    """集群滚动维护审批按 run_id 还原 Guard payload。"""
    from src.apps.node_manager.models import ClusterMaintenanceRun

    node_uuid = str(uuid.uuid4())
    run = ClusterMaintenanceRun.objects.create(
        idempotency_key=f"legacy-run-{uuid.uuid4().hex}",
        action_type="rolling_restart",
        action_snapshot={"volume_deletion": True},
        target_snapshot=[{"node_uuid": node_uuid}],
        status=ClusterMaintenanceRun.Status.WAITING_APPROVAL,
        deadline_at=timezone.now() + timedelta(hours=2),
    )
    request = _legacy_request(
        subject_type="cluster_maintenance_run",
        subject_id=str(run.run_id),
        status="pending",
        pending_context=json.dumps({"run_id": str(run.run_id)}),
    )

    run_legacy_approval_migration()

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.kind_id == "cluster.maintenance.run"
    assert guard.scope_kind == "system"
    assert guard.scope_id == "cluster_maintenance"
    assert guard.payload == {
        "run_id": str(run.run_id),
        "action_type": "rolling_restart",
        "node_uuids": [node_uuid],
        "volume_deletion": True,
    }


def test_node_storage_operation_mapping() -> None:
    """节点磁盘操作审批按 operation_id 还原 Guard payload。"""
    from src.apps.node_manager.models import NodeStorageOperation

    node = _create_node(f"legacy-storage-{uuid.uuid4().hex[:8]}")
    operation = NodeStorageOperation.objects.create(
        node=node,
        idempotency_key=f"legacy-storage-{uuid.uuid4().hex}",
        tier=NodeStorageOperation.Tier.DESTRUCTIVE,
        operation="wipe_disk",
        target_fingerprint="fp-legacy-storage",
        preview={
            "device": {"model": "NVMe SSD", "device_path": "/dev/nvme0n1"},
            "data_at_risk_bytes": 4096,
        },
        step_up_request_digest="b" * 64,
        status=NodeStorageOperation.Status.WAITING_APPROVAL,
    )
    request = _legacy_request(
        subject_type="node_storage_operation",
        subject_id=str(operation.operation_id),
        status="pending",
        pending_context="{}",
    )

    run_legacy_approval_migration()

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.kind_id == "node.storage.operate"
    assert guard.scope_kind == "node"
    assert guard.scope_id == str(node.uuid)
    assert guard.payload == {
        "operation_id": str(operation.operation_id),
        "node_uuid": str(node.uuid),
        "operation": "wipe_disk",
        "tier": "c_destructive",
        "target_fingerprint": "fp-legacy-storage",
        "execution_digest": "b" * 64,
        "device_model": "NVMe SSD",
        "device_path": "/dev/nvme0n1",
        "data_at_risk_bytes": 4096,
    }


def test_plugin_delegated_operation_mapping() -> None:
    """插件委托审批按旧绑定上下文还原 plugin.delegated.execute payload。"""
    task_uuid = str(uuid.uuid4())
    binding = {
        "schema": 1,
        "kind": "plugin_delegated_operation",
        "final_user_id": 1,
        "execution_task_uuid": task_uuid,
        "caller_plugin_id": "caller-plugin",
        "target_plugin_id": "target-plugin",
        "operation_id": "operation-1",
        "hook_name": "invoke_operation",
        "system_service": "node_install",
        "system_operation": "repair_command",
        "hook_payload_digest": "c" * 64,
    }
    request = _legacy_request(
        subject_type="plugin_delegated_operation",
        subject_id="plugin-delegation-1",
        status="approved",
        execution_task_uuid=task_uuid,
        pending_context=json.dumps(binding),
        resolved_at=timezone.now(),
    )

    run_legacy_approval_migration()

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.kind_id == "plugin.delegated.execute"
    assert guard.scope_kind == "system"
    assert guard.scope_id == "plugin"
    assert guard.payload == {
        "execution_task_uuid": task_uuid,
        "plugin_id": "target-plugin",
        "kind": "plugin_delegated_operation",
        "schema": 1,
        "hook": "invoke_operation",
        "system_service": "node_install",
        "system_operation": "repair_command",
        "payload_digest": "c" * 64,
        "requester_user_id": 1,
        "schema_payload": binding,
    }
    from src.apps.plugin.guard_delegation import resolve_approved_delegation

    resolved = resolve_approved_delegation(str(request.uuid))
    assert resolved is not None
    assert resolved["operation_id"] == "operation-1"
    assert resolved["execution_task_uuid"] == task_uuid
    assert resolved["target_plugin_id"] == "target-plugin"


def test_plugin_delegated_operation_without_binding_is_unmapped() -> None:
    """插件委托缺少可验证绑定时只归档，不生成 Guard 请求。"""
    task_uuid = str(uuid.uuid4())
    request = _legacy_request(
        subject_type="plugin_delegated_operation",
        subject_id="plugin-delegation-broken",
        execution_task_uuid=task_uuid,
        pending_context=json.dumps({"schema": 1, "kind": "plugin_delegated_operation"}),
    )

    stats = run_legacy_approval_migration()

    assert stats.unmapped == 1
    assert stats.unmapped_reasons["plugin_delegated_requester_mismatch"] == 1
    assert not GuardRequest.objects.filter(id=request.uuid).exists()
    assert GuardArchiveLegacy.objects.filter(source_id=str(request.uuid)).exists()


def test_runtime_host_force_release_mapping() -> None:
    """Runtime Host 强制释放审批按 operation_id 还原 Guard payload。"""
    from src.apps.core.runtime_control.models import (
        RuntimeHost,
        RuntimeHostRecoveryOperation,
    )

    host = RuntimeHost.objects.create(
        display_name="legacy-runtime-host",
        host_kind="dedicated",
        host_instance_id=uuid.uuid4(),
        architecture="arm64",
    )
    operation = RuntimeHostRecoveryOperation.objects.create(
        host=host,
        host_instance_id=host.host_instance_id,
        requested_by_user_id=3,
        state="pending_approval",
        idempotency_key=f"legacy-runtime-{uuid.uuid4().hex}",
        reason="主机永久离线",
    )
    request = _legacy_request(
        subject_type="runtime_host_force_release",
        subject_id=str(operation.id),
        status="pending",
        pending_context=json.dumps({"operation_id": str(operation.id)}),
    )

    run_legacy_approval_migration()

    guard = GuardRequest.objects.get(id=request.uuid)
    assert guard.kind_id == "runtime.host.force_release"
    assert guard.scope_kind == "system"
    assert guard.scope_id == "runtime"
    assert guard.payload == {
        "operation_id": str(operation.id),
        "host_id": str(host.id),
        "host_instance_id": str(host.host_instance_id),
        "reason": "主机永久离线",
    }
