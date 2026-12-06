"""配置漂移运行的 Guard 处理函数。"""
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
class DriftRunPayload:
    """漂移检测运行 payload。"""

    run_uuid: str
    profile_uuid: str
    group_id: int
    node_uuids: tuple[str, ...]


class DriftRunGuard:
    """配置漂移检测受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按集群解析范围。"""
        group_id = payload.get("group_id")
        if group_id is None:
            return None
        return ScopeRef(kind="group", id=str(group_id))

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示待采集节点数。"""
        return PreviewBundle(
            blocks=(
                Summary(
                    text=(
                        f"漂移检测 profile={payload.get('profile_uuid')}，"
                        f"{len(payload.get('node_uuids') or ())} 个节点"
                    )
                ),
            )
        )

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"配置漂移检测：{payload.get('profile_uuid')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后恢复漂移检测派发。"""
        from src.apps.group.drift.models import DriftRun
        from src.apps.workers.task_queue import TaskQueue

        run_uuid = str(ctx.payload.get("run_uuid") or "")
        run = DriftRun.objects.filter(uuid=run_uuid).first()
        if run is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "run_not_found"})
        if run.status in {"completed", "aborted"}:
            return ExecuteResult(ok=True, status="already_finished")
        claimed = DriftRun.objects.filter(
            uuid=run.uuid,
            status=DriftRun.Status.WAITING_GUARD,
        ).update(status=DriftRun.Status.PENDING)
        if not claimed:
            return ExecuteResult(ok=False, status="not_waiting_guard", detail={"status": run.status})
        TaskQueue.enqueue(
            queue="drift",
            task_type="drift:dispatch_run",
            payload={"run_uuid": str(run.uuid), "actor_id": run.triggered_by_id},
            idempotency_key=f"drift:{run.uuid}:guard:{ctx.guard_id}",
        )
        return ExecuteResult(ok=True, accepted=True, status="queued")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """运行已结束时失效。"""
        from src.apps.group.drift.models import DriftRun

        run = DriftRun.objects.filter(uuid=str(payload.get("run_uuid") or "")).first()
        if run is None:
            return InvalidationVerdict(valid=False, reason="run_not_found")
        if run.status not in {
            DriftRun.Status.PENDING,
            DriftRun.Status.WAITING_GUARD,
        }:
            return InvalidationVerdict(valid=False, reason=f"run_{run.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把等待中的漂移运行收敛为中止。"""
        from django.utils import timezone

        from src.apps.group.drift.models import DriftRun

        DriftRun.objects.filter(
            uuid=str(ctx.payload.get("run_uuid") or ""),
            status=DriftRun.Status.WAITING_GUARD,
        ).update(status=DriftRun.Status.ABORTED, completed_at=timezone.now())

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """漂移检测不可修订。"""
        raise ValueError("漂移检测运行不支持修订")

    def undo(self, ctx) -> None:
        """漂移检测不可撤销。"""
        raise ValueError("漂移检测运行不支持撤销")


def build_drift_run_kind() -> GuardKindSpec:
    """返回配置漂移检测运行的受控操作类型声明。"""
    return GuardKindSpec(
        id="cluster.drift.remediate",
        owner="drift",
        label_key="guard.kinds.clusterDriftRemediate",
        payload_schema=DriftRunPayload,
        base_risk=Risk.LOW,
        scope_kind="group",
        assessors=(),
        grant_match_fields=("profile_uuid", "group_id"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=DriftRunGuard,
    )
