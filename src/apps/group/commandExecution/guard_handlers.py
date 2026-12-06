"""集群命令的 Guard 处理函数。"""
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
        """展示待执行命令。"""
        shell = str(payload.get("shell") or "")
        return PreviewBundle(
            blocks=(
                Summary(text=shell[:200]),
                CodeBlock(code=shell, language="shell"),
            )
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
        """展示联邦成员与命令。"""
        shell = str(payload.get("shell") or "")
        return PreviewBundle(
            blocks=(
                Summary(text=f"联邦执行，{len(payload.get('group_ids') or ())} 个成员组"),
                CodeBlock(code=shell, language="shell"),
            )
        )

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
