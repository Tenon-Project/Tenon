"""集群定时任务下发计划的 Guard 处理函数。

节点自定时任务由 Node 按 Panel 下发的计划直接触发，Panel 无法逐次拦截。
因此统一门控落在**下发计划**这一动作上：创建、更新、启用任务时先提交
``cluster.group_task.schedule``，负责人完成离线确认（或团队审批）后才把
签名快照推送到节点；禁用、删除等降低权限的动作直接下发 ``remove``。
"""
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
class GroupTaskSchedulePayload:
    """定时任务计划下发的受控操作 payload（签名快照）。"""

    task_uuid: str
    group_id: int
    name: str
    exec_type: str
    command: str
    requested_by_user_id: int | None = None
    owner_user_id: int | None = None
    exec_path: str = ""
    interval: int | None = None
    time: float | None = None
    exec_count: int | None = None
    week: tuple[int, ...] = ()
    skip_if_running: bool = True
    enable: bool = True
    schedule_version: int = 1
    snapshot_hash: str = ""


class GroupTaskScheduleGuard:
    """集群定时任务计划下发。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """按任务所属集群解析资源范围。"""
        group_id = payload.get("group_id")
        if group_id is None:
            return None
        return ScopeRef(kind="group", id=str(group_id))

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示待下发命令与调度方式。"""
        command = str(payload.get("command") or "")
        return PreviewBundle(
            blocks=(
                Summary(
                    text=(
                        f"任务「{payload.get('name') or ''}」"
                        f" 执行类型 {payload.get('exec_type') or '-'}"
                    )[:200]
                ),
                CodeBlock(code=command, language="shell"),
            )
        )

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        name = " ".join(str(payload.get("name") or "").split())
        return f"下发集群定时任务「{name}」到集群 #{payload.get('group_id')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """审批通过后把计划快照推送到节点。"""
        from src.apps.group.group_task.services import schedule_guard

        payload = ctx.payload
        try:
            pushed = schedule_guard.push_schedule_payload(payload)
        except schedule_guard.SchedulePushError as error:
            # 清理可能的部分下发，并把任务收敛为暂停，避免节点残留未批准计划。
            schedule_guard.handle_schedule_terminal("failed", payload)
            return ExecuteResult(
                ok=False,
                status="failed",
                detail={"error": error.code},
            )
        return ExecuteResult(
            ok=True,
            status="pushed",
            detail={"pushed": pushed},
        )

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """任务被删除、禁用或内容变化后旧计划失效。"""
        from src.apps.group.group_task.services import schedule_guard

        return schedule_guard.schedule_payload_invalidation(payload)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """确认被拒绝、取消、过期或失效时暂停任务，避免节点继续执行旧计划。"""
        from src.apps.group.group_task.services import schedule_guard

        schedule_guard.handle_schedule_terminal(ctx.status, ctx.payload)

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """定时任务计划不支持在审批单内修订。"""
        raise ValueError("集群定时任务计划不支持修订")

    def undo(self, ctx) -> None:
        """定时任务计划不支持撤销。"""
        raise ValueError("集群定时任务计划不支持撤销")


def build_group_task_schedule_kind() -> GuardKindSpec:
    """返回集群定时任务计划下发的受控操作类型声明。"""
    return GuardKindSpec(
        id="cluster.group_task.schedule",
        owner="group_task",
        label_key="guard.kinds.clusterGroupTaskSchedule",
        payload_schema=GroupTaskSchedulePayload,
        base_risk=Risk.HIGH,
        scope_kind="group",
        assessors=("shell.command",),
        grant_match_fields=("task_uuid", "command"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=False,
        handlers=GroupTaskScheduleGuard,
    )
