"""Playbook 运行的 Guard 处理函数。"""
from __future__ import annotations

import uuid as _uuid
from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.contracts import (
    CodeBlock,
    ExecuteContext,
    ExecuteResult,
    GuardKindSpec,
    Headline,
    ImpactBlock,
    ImpactFactor,
    InvalidationVerdict,
    PlanBlock,
    PlanStep,
    PreviewBundle,
    Risk,
    ScopeRef,
    TargetsBlock,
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
        """按目标集群解析范围。

        Args:
            payload: Guard 操作载荷。

        Returns:
            目标集群对应的 ScopeRef，未指定 target_group_id 时返回 None。
        """
        group_id = payload.get("target_group_id")
        if group_id is None:
            return None
        return ScopeRef(kind="group", id=str(group_id))

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示 Playbook 步骤、目标节点、主脚本与影响说明。

        Args:
            payload: Guard 操作载荷。
            risk: 当前评估的风险等级。

        Returns:
            经脱敏处理的预览数据包 PreviewBundle。
        """
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle
        from src.apps.core.guard.shell.assessor import find_danger_spans
        from src.apps.group.manager.services.group_resolver import (
            resolve_group_preview_targets,
        )
        from src.apps.group.playbook.models import PlaybookRun, PlaybookStep

        raw_gid = payload.get("target_group_id")
        try:
            gid = None if isinstance(raw_gid, bool) or raw_gid is None else int(raw_gid)
        except (TypeError, ValueError):
            gid = None
        if gid is not None and gid <= 0:
            gid = None

        group_name, targets, node_total = resolve_group_preview_targets(
            payload.get("target_group_id"),
            payload.get("node_uuids"),
            limit=50,
        )
        run_uuid_raw = str(payload.get("run_uuid") or "").strip()
        step_uuid_raw = str(payload.get("step_uuid") or "").strip()
        step_order = payload.get("step_order")
        operation = str(payload.get("operation") or "")
        shell = str(payload.get("shell") or "")

        playbook_name = ""
        plan_steps: list[PlanStep] = []
        run = None
        if run_uuid_raw and gid is not None:
            try:
                run = (
                    PlaybookRun.objects.select_related("playbook")
                    .filter(uuid=_uuid.UUID(run_uuid_raw), target_group_id=gid)
                    .first()
                )
            except (TypeError, ValueError):
                run = None

        if run is not None and run.playbook is not None:
            playbook_name = str(run.playbook.name or "")
            steps = list(
                PlaybookStep.objects.select_related("template")
                .filter(playbook=run.playbook)
                .order_by("order")[:50]
            )
            for step in steps:
                is_current = (
                    (step_uuid_raw and str(step.uuid) == step_uuid_raw)
                    or (step_order is not None and int(step.order) == int(step_order))
                )
                step_label = f"步骤 {step.order}" + (
                    f"：{step.name}" if step.name else ""
                )
                template_name = step.template.name if step.template_id else ""
                detail_parts = []
                if template_name:
                    detail_parts.append(f"模板：{template_name}")
                detail_parts.append(f"失败策略：{step.on_failure}")
                if is_current:
                    detail_parts.append(f"当前待审批（{operation or 'execute'}）")
                plan_steps.append(
                    PlanStep(
                        label=step_label,
                        detail=" · ".join(detail_parts),
                        batch=int(step.order),
                    )
                )

        if not plan_steps:
            order_label = f"步骤 {step_order}" if step_order is not None else "当前步骤"
            plan_steps.append(
                PlanStep(
                    label=order_label,
                    detail=f"操作：{operation or 'execute'}",
                    batch=int(step_order) if isinstance(step_order, int) else None,
                )
            )

        spans = find_danger_spans(shell)
        factors: list[ImpactFactor] = []
        if spans:
            categories = "、".join(dict.fromkeys(span.reason for span in spans))
            factors.append(
                ImpactFactor(
                    label_key="guard.impact.danger_shell_pattern",
                    risk=risk,
                    detail=f"命中高危命令规则：{categories}",
                )
            )
        factors.append(
            ImpactFactor(
                label_key="guard.impact.playbook_execution",
                risk=risk,
                detail=(
                    f"将在 {node_total} 台受管节点执行 Playbook"
                    + (f"「{playbook_name}」" if playbook_name else "")
                    + f"（步骤 {step_order if step_order is not None else '-'}）"
                ),
            )
        )
        if node_total > 1:
            factors.append(
                ImpactFactor(
                    label_key="guard.impact.batch_targets",
                    risk=Risk.MEDIUM if risk < Risk.MEDIUM else risk,
                    detail=f"将作用于 {node_total} 台受管节点",
                )
            )

        blocks: list[object] = [
            TargetsBlock(kind="node", items=targets, total=node_total),
            PlanBlock(strategy="sequential", steps=tuple(plan_steps)),
        ]
        if shell.strip():
            blocks.append(CodeBlock(code=shell, language="shell", danger_spans=spans))
        blocks.append(ImpactBlock(reversible=False, factors=tuple(factors)))

        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="run_playbook",
                object_kind="playbook",
                count=node_total,
                object_label=playbook_name or group_name or operation or None,
            ),
            blocks=tuple(blocks),  # type: ignore[arg-type]
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。

        Args:
            payload: Guard 操作载荷。

        Returns:
            不超过 160 字符的摘要字符串。
        """
        return f"Playbook 步骤 {payload.get('step_order')}：{payload.get('operation')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后重新入队 Playbook 运行。

        Args:
            ctx: Guard 执行上下文。

        Returns:
            表示入队成功或缺少 run_uuid 失败的 ExecuteResult。
        """
        from src.apps.group.playbook.tasks import enqueue_playbook_run

        run_uuid = str(ctx.payload.get("run_uuid") or "")
        if not run_uuid:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_run_uuid"})
        enqueue_playbook_run(run_uuid, approval_request_uuid=ctx.guard_id)
        return ExecuteResult(ok=True, accepted=True, status="queued")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """运行已结束时失效。

        Args:
            payload: Guard 操作载荷。

        Returns:
            标识当前审批是否仍然有效的 InvalidationVerdict。
        """
        from src.apps.group.playbook.models import PlaybookRun

        run = PlaybookRun.objects.filter(uuid=str(payload.get("run_uuid") or "")).first()
        if run is None:
            return InvalidationVerdict(valid=False, reason="run_not_found")
        if run.status not in {"pending", "running", "blocked"}:
            return InvalidationVerdict(valid=False, reason=f"run_{run.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把等待审批的运行收敛为失败。

        Args:
            ctx: Guard 终态回调上下文。
        """
        from django.utils import timezone

        from src.apps.group.playbook.models import PlaybookRun

        PlaybookRun.objects.filter(
            uuid=str(ctx.payload.get("run_uuid") or ""),
            status="blocked",
        ).update(status="failed", completed_at=timezone.now())

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """Playbook 步骤不可修订。

        Args:
            old_payload: 原操作载荷。
            new_payload: 新操作载荷。

        Raises:
            ValueError: 始终抛出，表明不支持修订。
        """
        raise ValueError("Playbook 运行不支持修订")

    def undo(self, ctx) -> None:
        """Playbook 运行不支持撤销。

        Args:
            ctx: Guard 撤销上下文。

        Raises:
            ValueError: 始终抛出，表明不支持撤销。
        """
        raise ValueError("Playbook 运行不支持撤销")


def build_playbook_run_kind() -> GuardKindSpec:
    """返回 Playbook 运行的受控操作类型声明。

    Returns:
        cluster.playbook.run 的 GuardKindSpec 声明对象。
    """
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
