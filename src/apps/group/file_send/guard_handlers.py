"""集群文件分发的 Guard 处理函数。"""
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
class FileDeployPayload:
    """集群文件分发 payload。"""

    task_uuid: str
    group_id: int
    bundle_id: str
    node_uuids: tuple[str, ...]
    receive_directory: str


class FileDeployGuard:
    """集群文件分发受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按集群解析范围。"""
        group_id = payload.get("group_id")
        if group_id is None:
            return None
        return ScopeRef(kind="group", id=str(group_id))

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示待分发目标。"""
        return PreviewBundle(
            blocks=(
                Summary(
                    text=(
                        f"向 {len(payload.get('node_uuids') or ())} 个节点分发到 "
                        f"{payload.get('receive_directory')}"
                    )
                ),
            )
        )

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"集群文件分发：{payload.get('receive_directory')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后恢复文件分发。"""
        from src.apps.group.file_send.models import DistributionTaskV2
        from src.apps.group.file_send.services.file_send_service_v2 import (
            FileSendServiceV2,
        )

        task_uuid = str(ctx.payload.get("task_uuid") or "")
        task = DistributionTaskV2.objects.filter(uuid=task_uuid).first()
        if task is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "task_not_found"})
        if task.status in {"completed", "partial", "failed"}:
            return ExecuteResult(ok=True, status="already_finished")
        claimed = DistributionTaskV2.objects.filter(
            uuid=task.uuid,
            status="waiting_guard",
        ).update(status="pending")
        if not claimed:
            return ExecuteResult(ok=False, status="not_waiting_guard", detail={"status": task.status})
        FileSendServiceV2.enqueue_dispatch(task_uuid, task.dispatch_generation)
        return ExecuteResult(ok=True, accepted=True, status="queued")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """任务已结束时失效。"""
        from src.apps.group.file_send.models import DistributionTaskV2

        task = DistributionTaskV2.objects.filter(
            uuid=str(payload.get("task_uuid") or ""),
        ).first()
        if task is None:
            return InvalidationVerdict(valid=False, reason="task_not_found")
        if task.status not in {"pending", "waiting_guard"}:
            return InvalidationVerdict(valid=False, reason=f"task_{task.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把等待中的分发任务收敛为失败。"""
        from django.utils import timezone

        from src.apps.group.file_send.models import DistributionTaskV2

        DistributionTaskV2.objects.filter(
            uuid=str(ctx.payload.get("task_uuid") or ""),
            status="waiting_guard",
        ).update(
            status="failed",
            completed_at=timezone.now(),
        )

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """文件分发不可修订。"""
        raise ValueError("集群文件分发不支持修订")

    def undo(self, ctx) -> None:
        """文件分发不支持撤销。"""
        raise ValueError("集群文件分发不支持撤销")


def build_file_deploy_kind() -> GuardKindSpec:
    """返回集群文件分发的受控操作类型声明。"""
    return GuardKindSpec(
        id="cluster.file.deploy",
        owner="file_send",
        label_key="guard.kinds.clusterFileDeploy",
        payload_schema=FileDeployPayload,
        base_risk=Risk.HIGH,
        scope_kind="group",
        assessors=(),
        grant_match_fields=("group_id", "bundle_id", "receive_directory"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=FileDeployGuard,
    )
