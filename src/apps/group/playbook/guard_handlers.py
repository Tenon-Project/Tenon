"""Playbook 运行的 Guard 处理函数。"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.contracts import (
    CodeBlock,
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
class PlaybookRunPayload:
    """Playbook 单步执行 payload。"""

    run_uuid: str
    step_uuid: str
    step_order: int
    operation: str
    target_group_id: int
    node_uuids: tuple[str, ...]
    shell: str


class PlaybookRunGuard:
    """Playbook 运行受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按目标集群解析范围。"""
        group_id = payload.get("target_group_id")
        if group_id is None:
            return None
        return ScopeRef(kind="group", id=str(group_id))

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示待执行的渲染命令。"""
        shell = str(payload.get("shell") or "")
        return PreviewBundle(
            blocks=(
                Summary(text=f"Playbook 步骤 {payload.get('step_order')}"),
                CodeBlock(code=shell, language="shell"),
            )
        )

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"Playbook 步骤 {payload.get('step_order')}：{payload.get('operation')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后重新入队 Playbook 运行。"""
        from src.apps.group.playbook.tasks import enqueue_playbook_run

        run_uuid = str(ctx.payload.get("run_uuid") or "")
        if not run_uuid:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_run_uuid"})
        enqueue_playbook_run(run_uuid, approval_request_uuid=ctx.guard_id)
        return ExecuteResult(ok=True, accepted=True, status="queued")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """运行已结束时失效。"""
        from src.apps.group.playbook.models import PlaybookRun

        run = PlaybookRun.objects.filter(uuid=str(payload.get("run_uuid") or "")).first()
        if run is None:
            return InvalidationVerdict(valid=False, reason="run_not_found")
        if run.status not in {"pending", "running", "blocked"}:
            return InvalidationVerdict(valid=False, reason=f"run_{run.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把等待审批的运行收敛为失败。"""
        from django.utils import timezone

        from src.apps.group.playbook.models import PlaybookRun

        PlaybookRun.objects.filter(
            uuid=str(ctx.payload.get("run_uuid") or ""),
            status="blocked",
        ).update(status="failed", completed_at=timezone.now())

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """Playbook 步骤不可修订。"""
        raise ValueError("Playbook 运行不支持修订")

    def undo(self, ctx) -> None:
        """Playbook 运行不支持撤销。"""
        raise ValueError("Playbook 运行不支持撤销")


def build_playbook_run_kind() -> GuardKindSpec:
    """返回 Playbook 运行的受控操作类型声明。"""
    return GuardKindSpec(
        id="cluster.playbook.run",
        owner="playbook",
        label_key="guard.kinds.clusterPlaybookRun",
        payload_schema=PlaybookRunPayload,
        base_risk=Risk.LOW,
        scope_kind="group",
        assessors=("shell.command",),
        grant_match_fields=("run_uuid", "step_uuid", "operation", "shell"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=PlaybookRunGuard,
    )
