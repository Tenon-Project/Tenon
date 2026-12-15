"""集群命令的 Guard 处理函数。"""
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
    PreviewBundle,
    Risk,
    ScopeRef,
    TargetRef,
    TargetsBlock,
    TerminalContext,
)


@dataclass(frozen=True)
class ClusterCommandPayload:
    """集群命令受控操作 payload。"""

    shell: str
    group_id: int
    task_uuid: str = ""
    node_uuids: tuple[str, ...] = ()
    source: str = "manual"


class ClusterCommandGuard:
    """集群命令受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按集群解析资源范围。"""
        group_id = payload.get("group_id")
        if group_id is None:
            return None
        return ScopeRef(kind="group", id=str(group_id))

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示待执行命令、目标节点与危险片段影响。"""
        from src.apps.core.guard.shell.assessor import find_danger_spans
        from src.apps.group.manager.services.group_resolver import (
            resolve_group_preview_targets,
        )

        shell = str(payload.get("shell") or "")
        group_name, targets, total = resolve_group_preview_targets(
            payload.get("group_id"),
            payload.get("node_uuids"),
            limit=50,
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
                label_key="guard.impact.irreversible_shell",
                risk=risk,
                detail="命令在受管节点执行后不可自动回滚",
            )
        )
        if total > 1:
            factors.append(
                ImpactFactor(
                    label_key="guard.impact.batch_targets",
                    risk=Risk.MEDIUM if risk < Risk.MEDIUM else risk,
                    detail=f"将作用于 {total} 台受管节点",
                )
            )
        return PreviewBundle(
            version=2,
            headline=Headline(
                action="execute",
                object_kind="node",
                count=total,
                object_label=group_name or None,
            ),
            blocks=(
                TargetsBlock(kind="node", items=targets, total=total),
                CodeBlock(code=shell, language="shell", danger_spans=spans),
                ImpactBlock(reversible=False, factors=tuple(factors)),
            ),
        )

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        shell = " ".join(str(payload.get("shell") or "").split())
        return f"在集群执行命令：{shell[:160]}"

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """恢复被审批挂起的命令执行。"""
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.workers.task_queue import TaskQueue

        task_uuid = str(ctx.payload.get("task_uuid") or "")
        if not task_uuid:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_task_uuid"})
        task = ClusterExecute.objects.filter(uuid=task_uuid).first()
        if task is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "task_not_found"})
        if task.phase == "completed":
            return ExecuteResult(ok=True, status="already_completed")
        claimed = ClusterExecute.objects.filter(
            uuid=task.uuid,
            phase="paused",
            started_at__isnull=True,
        ).update(phase="pending", started_at=None)
        if not claimed:
            return ExecuteResult(ok=False, status="not_paused", detail={"phase": task.phase})
        TaskQueue.enqueue(
            queue="command_dispatch",
            task_type="command.execute",
            payload={"task_uuid": str(task.uuid)},
            idempotency_key=f"guard:{ctx.guard_id}:{ctx.revision}",
        )
        return ExecuteResult(ok=True, accepted=True, status="queued")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """任务被删除或已完成时失效。"""
        from src.apps.group.commandExecution.models import ClusterExecute

        task_uuid = str(payload.get("task_uuid") or "")
        if not task_uuid:
            return InvalidationVerdict(valid=True)
        task = ClusterExecute.objects.filter(uuid=task_uuid).first()
        if task is None:
            return InvalidationVerdict(valid=False, reason="task_not_found")
        if task.phase in {"completed", "failed", "aborted"}:
            return InvalidationVerdict(valid=False, reason=f"task_{task.phase}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把暂停任务收敛为失败。"""
        from src.apps.group.commandExecution.models import ClusterExecute

        task_uuid = str(ctx.payload.get("task_uuid") or "")
        if not task_uuid:
            return
        ClusterExecute.objects.filter(
            uuid=task_uuid,
            phase="paused",
            started_at__isnull=True,
        ).update(phase="failed")

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """集群命令不可修订。"""
        raise ValueError("集群命令不支持修订")

    def undo(self, ctx) -> None:
        """集群命令不支持撤销。"""
        raise ValueError("集群命令不支持撤销")


@dataclass(frozen=True)
class FederationExecutePayload:
    """集群联邦执行 payload。"""

    federation_uuid: str
    execution_id: str
    user_id: int
    shell: str
    base_path: str = ""
    strategy: Mapping[str, object] | None = None
    abort_on_failure: bool = True
    group_ids: tuple[int, ...] = ()


class FederationExecuteGuard:
    """集群联邦执行受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """联邦跨多个集群，按系统范围处理。"""
        return ScopeRef(kind="system", id="cluster_federation")

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示联邦成员集群、待执行命令、危险片段与影响面。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle
        from src.apps.core.guard.shell.assessor import find_danger_spans
        from src.apps.group.manager.models import (
            ClusterFederation,
            FederationMember,
            Node_Group,
        )
        from src.apps.node_manager.models import Node

        shell = str(payload.get("shell") or "")
        fed_uuid_raw = str(payload.get("federation_uuid") or "").strip()
        abort_on_failure = bool(payload.get("abort_on_failure", True))

        federation = None
        if fed_uuid_raw:
            try:
                federation = ClusterFederation.objects.filter(
                    uuid=_uuid.UUID(fed_uuid_raw)
                ).first()
            except (TypeError, ValueError):
                federation = None

        target_items: list[TargetRef] = []
        group_count = 0
        if federation is not None:
            members_qs = FederationMember.objects.select_related("group").filter(
                federation=federation
            )
            group_count = members_qs.count()
            members = list(members_qs.order_by("order", "group_id")[:50])
            group_ids = [m.group_id for m in members]
            online_counts, total_counts = _group_online_stats(group_ids, Node)
            for member in members:
                gid = member.group_id
                total_nodes = total_counts.get(gid, 0)
                online_nodes = online_counts.get(gid, 0)
                if online_nodes > 0:
                    status = "online"
                elif total_nodes > 0:
                    status = "offline"
                else:
                    status = "unknown"
                target_items.append(
                    TargetRef(
                        id=str(gid),
                        label=str(member.group.name or f"Cluster #{gid}"),
                        status=status,
                        note=f"角色：{member.role} · 顺序：{member.order} · 在线 {online_nodes}/{total_nodes}",
                    )
                )
        else:
            raw_gids = payload.get("group_ids") or ()
            parsed_gids: list[int] = []
            for raw_gid in raw_gids:
                try:
                    gid_int = int(raw_gid)
                    if gid_int > 0 and gid_int not in parsed_gids:
                        parsed_gids.append(gid_int)
                except (TypeError, ValueError):
                    continue
            group_count = len(parsed_gids)
            if parsed_gids:
                groups_by_id = {
                    g.id: g
                    for g in Node_Group.objects.filter(id__in=parsed_gids[:50]).only(
                        "id", "name"
                    )
                }
                online_counts, total_counts = _group_online_stats(
                    parsed_gids[:50], Node
                )
                for gid in parsed_gids[:50]:
                    group_obj = groups_by_id.get(gid)
                    total_nodes = total_counts.get(gid, 0)
                    online_nodes = online_counts.get(gid, 0)
                    status = (
                        "online"
                        if online_nodes > 0
                        else ("offline" if total_nodes > 0 else "unknown")
                    )
                    target_items.append(
                        TargetRef(
                            id=str(gid),
                            label=(
                                str(group_obj.name)
                                if group_obj is not None
                                else f"Cluster #{gid}"
                            ),
                            status=status,
                            note=f"在线 {online_nodes}/{total_nodes}",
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
                label_key="guard.impact.federation_blast_radius",
                risk=risk,
                detail=(
                    f"将跨 {group_count} 个联邦成员集群编排执行"
                    f"（失败策略：{'中止后续集群' if abort_on_failure else '继续执行'}）"
                ),
            )
        )
        factors.append(
            ImpactFactor(
                label_key="guard.impact.irreversible_shell",
                risk=risk,
                detail="联邦命令在受管节点执行后不可自动回滚",
            )
        )

        fed_label = (
            str(federation.name or "")
            if federation is not None
            else str(payload.get("federation_uuid") or "")
        )
        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="federation_execute",
                object_kind="group",
                count=group_count,
                object_label=fed_label or None,
            ),
            blocks=(
                TargetsBlock(kind="group", items=tuple(target_items), total=group_count),
                CodeBlock(code=shell, language="shell", danger_spans=spans),
                ImpactBlock(reversible=False, factors=tuple(factors)),
            ),
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"集群联邦执行：{payload.get('federation_uuid')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后入队联邦执行 worker。"""
        from src.apps.group.manager.models import ClusterFederation
        from src.apps.workers.task_queue import TaskQueue

        payload = ctx.payload
        execution_id = str(payload.get("execution_id") or "")
        if not execution_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_execution_id"})
        actor_user_id = ctx.actor.user_id
        if actor_user_id is None or int(payload.get("user_id") or 0) != actor_user_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "actor_mismatch"})
        if not ClusterFederation.objects.filter(
            uuid=str(payload.get("federation_uuid") or ""),
        ).exists():
            return ExecuteResult(ok=False, status="failed", detail={"error": "federation_not_found"})
        TaskQueue.enqueue(
            queue="command_dispatch",
            task_type="cluster_federation.execute",
            task_id=execution_id,
            idempotency_key=f"cluster-federation:{execution_id}",
            payload={
                "federation_uuid": str(payload.get("federation_uuid") or ""),
                "execution_id": execution_id,
                "user_id": actor_user_id,
                "shell": str(payload.get("shell") or ""),
                "base_path": str(payload.get("base_path") or ""),
                "strategy": dict(payload.get("strategy") or {}),
                "abort_on_failure": bool(payload.get("abort_on_failure", True)),
            },
        )
        return ExecuteResult(ok=True, accepted=True, status="queued")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """联邦不存在时失效。"""
        from src.apps.group.manager.models import ClusterFederation

        exists = ClusterFederation.objects.filter(
            uuid=str(payload.get("federation_uuid") or ""),
        ).exists()
        return InvalidationVerdict(valid=exists, reason="" if exists else "federation_not_found")

    def on_terminal(self, ctx: TerminalContext) -> None:
        """联邦执行无持久业务行需要收敛。"""
        return None

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """联邦执行不可修订。"""
        raise ValueError("集群联邦执行不支持修订")

    def undo(self, ctx) -> None:
        """联邦执行不支持撤销。"""
        raise ValueError("集群联邦执行不支持撤销")


def _group_online_stats(
    group_ids: list[int],
    node_model,
) -> tuple[dict[int, int], dict[int, int]]:
    """统计一组集群中各集群的总节点与在线节点数量（单条 SQL 聚合）。"""
    if not group_ids:
        return {}, {}
    from django.db.models import Count, Q

    rows = (
        node_model.objects.filter(group_memberships__group_id__in=group_ids)
        .values("group_memberships__group_id")
        .annotate(
            total=Count("uuid", distinct=True),
            online=Count("uuid", filter=Q(node_baseinfo__online=True), distinct=True),
        )
    )
    total_counts: dict[int, int] = {}
    online_counts: dict[int, int] = {}
    for row in rows:
        gid = int(row["group_memberships__group_id"])
        total_counts[gid] = int(row["total"] or 0)
        online_counts[gid] = int(row["online"] or 0)
    return online_counts, total_counts


def build_federation_execute_kind() -> GuardKindSpec:
    """返回集群联邦执行的受控操作类型声明。"""
    return GuardKindSpec(
        id="cluster.federation.execute",
        owner="command_execution",
        label_key="guard.kinds.clusterFederationExecute",
        payload_schema=FederationExecutePayload,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=("shell.command",),
        grant_match_fields=("federation_uuid", "shell"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=FederationExecuteGuard,
    )


def build_cluster_command_kind() -> GuardKindSpec:
    """返回集群命令的受控操作类型声明。"""
    return GuardKindSpec(
        id="cluster.command.execute",
        owner="command_execution",
        label_key="guard.kinds.clusterCommandExecute",
        payload_schema=ClusterCommandPayload,
        base_risk=Risk.MEDIUM,
        scope_kind="group",
        assessors=("shell.command",),
        grant_match_fields=("shell", "group_id"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=ClusterCommandGuard,
    )
