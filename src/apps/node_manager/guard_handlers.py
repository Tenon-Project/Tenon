"""节点系统管理操作的 Guard 处理函数。"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.contracts import (
    ExecuteContext,
    ExecuteResult,
    GuardKindSpec,
    InvalidationVerdict,
    PreviewBundle,
    Risk,
    ScopeRef,
    Summary,
    TerminalContext,
)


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
        """展示待执行的系统管理操作。"""
        domain = str(payload.get("domain") or "")
        operation = str(payload.get("operation") or "")
        resource_id = str(payload.get("resource_id") or "")
        return PreviewBundle(
            blocks=(
                Summary(text=f"{domain}/{operation} {resource_id}".strip()),
            )
        )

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
        """展示维护窗口信息。"""
        return PreviewBundle(
            blocks=(
                Summary(
                    text=(
                        f"节点 {payload.get('node_uuid')} 进入维护模式："
                        f"{payload.get('reason')}"
                    )
                ),
            )
        )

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
        """展示维护操作。"""
        return PreviewBundle(
            blocks=(Summary(text=f"节点维护：{payload.get('operation')}"),)
        )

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
        """展示清理执行摘要。"""
        volume = "（含数据卷删除）" if payload.get("volume_deletion") else ""
        return PreviewBundle(blocks=(Summary(text=f"维护预览执行{volume}"),))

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
        """展示滚动范围。"""
        return PreviewBundle(
            blocks=(
                Summary(
                    text=(
                        f"集群滚动维护 {payload.get('action_type')}，"
                        f"{len(payload.get('node_uuids') or ())} 个节点"
                    )
                ),
            )
        )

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
        """展示磁盘影响面。"""
        return PreviewBundle(
            blocks=(
                Summary(
                    text=(
                        f"{payload.get('operation')} {payload.get('device_path')}，"
                        f"风险数据 {payload.get('data_at_risk_bytes')} 字节"
                    )
                ),
            )
        )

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
