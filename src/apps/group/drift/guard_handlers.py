"""配置漂移运行的 Guard 处理函数。"""
from __future__ import annotations

import uuid as _uuid
from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.contracts import (
    Diff,
    ExecuteContext,
    ExecuteResult,
    GuardKindSpec,
    Headline,
    ImpactBlock,
    ImpactFactor,
    InvalidationVerdict,
    PreviewBundle,
    Risk,
    ScopeRef,
    TargetsBlock,
    TerminalContext,
)


@dataclass(frozen=True)
class DriftRunPayload:
    """漂移检测运行载荷。"""

    run_uuid: str
    profile_uuid: str
    group_id: int
    node_uuids: tuple[str, ...]


class DriftRunGuard:
    """配置漂移检测受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按集群解析作用域。

        Args:
            payload: 操作载荷映射

        Returns:
            解析得到的集群作用域引用；缺少 ``group_id`` 时返回 ``None``
        """
        group_id = payload.get("group_id")
        if group_id is None:
            return None
        return ScopeRef(kind="group", id=str(group_id))

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示待修复或检测的目标节点、配置漂移前后对比与影响。

        Args:
            payload: 操作载荷映射
            risk: 评估得到的风险等级

        Returns:
            经过脱敏与校验的预览数据包
        """
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle
        from src.apps.group.drift.models import DriftFinding, DriftProfile
        from src.apps.group.manager.models import NodeGroupRule
        from src.apps.group.manager.services.group_resolver import (
            resolve_group_preview_targets,
        )

        group_id_raw = payload.get("group_id")
        group_name, targets, node_total = resolve_group_preview_targets(
            group_id_raw,
            payload.get("node_uuids"),
            limit=50,
        )
        try:
            gid = int(group_id_raw)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            gid = 0

        profile_uuid_raw = str(payload.get("profile_uuid") or "").strip()
        if not group_name and profile_uuid_raw and gid > 0:
            try:
                profile = (
                    DriftProfile.objects.select_related("group")
                    .filter(uuid=_uuid.UUID(profile_uuid_raw), group_id=gid)
                    .first()
                )
                if profile is not None and profile.group is not None:
                    group_name = str(profile.group.name or "")
            except (TypeError, ValueError):
                pass

        diff_blocks: list[Diff] = []
        drift_count = 0
        run_uuid_raw = str(payload.get("run_uuid") or "").strip()
        if run_uuid_raw and gid > 0:
            try:
                run_uuid = _uuid.UUID(run_uuid_raw)
                is_dynamic = NodeGroupRule.objects.filter(
                    group_id=gid, kind="dynamic"
                ).exists()
                findings_qs = DriftFinding.objects.select_related("node", "probe").filter(
                    run_id=run_uuid,
                    run__profile__group_id=gid,
                )
                if is_dynamic:
                    findings_qs = findings_qs.filter(
                        node__group_resolutions__group_id=gid,
                        node__group_resolutions__source="rule",
                    )
                else:
                    findings_qs = findings_qs.filter(
                        node__group_memberships__group_id=gid
                    )
                raw_node_uuids = payload.get("node_uuids")
                if isinstance(raw_node_uuids, (list, tuple, set, frozenset)) and raw_node_uuids:
                    parsed_nodes: list[_uuid.UUID] = []
                    for item in raw_node_uuids:
                        try:
                            parsed_nodes.append(_uuid.UUID(str(item)))
                        except (TypeError, ValueError):
                            continue
                    if parsed_nodes:
                        findings_qs = findings_qs.filter(node_id__in=parsed_nodes)
                    else:
                        findings_qs = findings_qs.none()
                findings_qs = findings_qs.distinct()
                drift_count = findings_qs.count()
                for finding in findings_qs.order_by("-detected_at", "uuid")[:10]:
                    prefix = f"[{finding.node.name} / {finding.probe.name}]"
                    diff_blocks.append(
                        Diff(
                            before=f"{prefix}\n{finding.baseline_value}",
                            after=f"{prefix}\n{finding.actual_value}",
                        )
                    )
            except (TypeError, ValueError):
                drift_count = 0

        factors: list[ImpactFactor] = [
            ImpactFactor(
                label_key="guard.impact.drift_remediation",
                risk=risk,
                detail=(
                    f"涉及 {node_total} 台受管节点的配置漂移检测与处理"
                    + (f"（发现 {drift_count} 处偏差）" if drift_count else "")
                ),
            )
        ]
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
            *diff_blocks,
            ImpactBlock(reversible=False, factors=tuple(factors)),
        ]
        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="remediate_drift",
                object_kind="drift",
                count=drift_count,
                object_label=group_name or None,
            ),
            blocks=tuple(blocks),  # type: ignore[arg-type]
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。

        Args:
            payload: 操作载荷映射

        Returns:
            长度不超过 160 个字符的摘要文本
        """
        return f"配置漂移检测：{payload.get('profile_uuid')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后恢复漂移检测派发。

        Args:
            ctx: 受控操作执行上下文

        Returns:
            执行结果对象，标明是否已成功入队或已处于终态
        """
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
        """判断运行是否已结束而导致待审批记录失效。

        Args:
            payload: 操作载荷映射

        Returns:
            失效判定结果对象
        """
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
        """拒绝或取消时将等待中的漂移运行收敛为中止状态。

        Args:
            ctx: 受控操作终态回调上下文
        """
        from django.utils import timezone

        from src.apps.group.drift.models import DriftRun

        DriftRun.objects.filter(
            uuid=str(ctx.payload.get("run_uuid") or ""),
            status=DriftRun.Status.WAITING_GUARD,
        ).update(status=DriftRun.Status.ABORTED, completed_at=timezone.now())

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """漂移检测不支持修订，调用时直接抛出异常。

        Args:
            old_payload: 原操作载荷映射
            new_payload: 新操作载荷映射

        Raises:
            ValueError: 始终抛出，表明漂移检测运行不支持修订
        """
        raise ValueError("漂移检测运行不支持修订")

    def undo(self, ctx) -> None:
        """漂移检测不支持撤销，调用时直接抛出异常。

        Args:
            ctx: 受控操作撤销上下文

        Raises:
            ValueError: 始终抛出，表明漂移检测运行不支持撤销
        """
        raise ValueError("漂移检测运行不支持撤销")


def build_drift_run_kind() -> GuardKindSpec:
    """返回配置漂移检测运行的受控操作类型声明。

    Returns:
        配置漂移检测运行的 ``GuardKindSpec`` 声明对象
    """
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
