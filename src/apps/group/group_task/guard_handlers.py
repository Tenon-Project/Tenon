"""集群定时任务下发计划的 Guard 处理函数。

节点自定时任务由 Node 按 Panel 下发的计划直接触发，Panel 无法逐次拦截。
因此统一门控落在**下发计划**这一动作上：创建、更新、启用任务时先提交
``cluster.group_task.schedule``，负责人完成离线确认（或团队审批）后才把
签名快照推送到节点；禁用、删除等降低权限的动作直接下发 ``remove``。
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.utils import timezone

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
        """展示定时任务调度计划、待执行脚本、目标节点与影响说明。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle
        from src.apps.core.guard.shell.assessor import find_danger_spans
        from src.apps.group.manager.services.group_resolver import (
            resolve_group_preview_targets,
        )

        task_name = str(payload.get("name") or "")
        exec_type = str(payload.get("exec_type") or "").strip()
        command = str(payload.get("command") or "")
        group_name, targets, node_total = resolve_group_preview_targets(
            payload.get("group_id"),
            limit=50,
        )
        strategy, plan_steps = _build_schedule_plan(payload)
        spans = find_danger_spans(command)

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
                label_key="guard.impact.scheduled_persistence",
                risk=risk,
                detail=f"定时任务计划将持久下发至 {node_total} 台受管节点按策略自动触发",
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

        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="schedule_task",
                object_kind="task",
                count=node_total,
                object_label=task_name or group_name or None,
            ),
            blocks=(
                PlanBlock(strategy=strategy, steps=plan_steps),
                CodeBlock(code=command, language="shell", danger_spans=spans),
                TargetsBlock(kind="node", items=targets, total=node_total),
                ImpactBlock(reversible=False, factors=tuple(factors)),
            ),
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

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


_WEEKDAY_NAMES = {
    1: "周一",
    2: "周二",
    3: "周三",
    4: "周四",
    5: "周五",
    6: "周六",
    7: "周日",
}


def _build_schedule_plan(payload: Mapping[str, object]) -> tuple[str, tuple[PlanStep, ...]]:
    """根据调度配置计算策略描述与后续最多 3 次计划触发时间。"""
    exec_type = str(payload.get("exec_type") or "").strip()
    now = timezone.localtime(timezone.now())
    steps: list[PlanStep] = []

    if exec_type == "cycle":
        raw_time = payload.get("time")
        raw_week = payload.get("week")
        week_days: tuple[int, ...] = tuple(
            int(item)
            for item in (raw_week if isinstance(raw_week, (list, tuple)) else ())
            if isinstance(item, int) and 1 <= item <= 7
        )
        if isinstance(raw_time, (int, float)) and not isinstance(raw_time, bool):
            total_seconds = max(0, int(raw_time)) % 86400
            hour, rem = divmod(total_seconds, 3600)
            minute = rem // 60
            cron_dow = (
                ",".join(str(0 if d == 7 else d) for d in sorted(set(week_days)))
                if week_days
                else "*"
            )
            strategy = f"cron: {minute} {hour} * * {cron_dow}"
            allowed_days = set(week_days) if week_days else {1, 2, 3, 4, 5, 6, 7}
            weekday_desc = (
                "、".join(_WEEKDAY_NAMES[d] for d in sorted(allowed_days))
                if week_days
                else "每天"
            )
            for offset in range(30):
                candidate_date = (now + timedelta(days=offset)).date()
                candidate_dt = now.replace(
                    year=candidate_date.year,
                    month=candidate_date.month,
                    day=candidate_date.day,
                    hour=hour,
                    minute=minute,
                    second=0,
                    microsecond=0,
                )
                if candidate_dt <= now:
                    continue
                if candidate_dt.isoweekday() not in allowed_days:
                    continue
                steps.append(
                    PlanStep(
                        label=f"第 {len(steps) + 1} 次计划触发",
                        detail=f"周期触发（{weekday_desc} {hour:02d}:{minute:02d}）",
                        at=candidate_dt.isoformat(),
                    )
                )
                if len(steps) >= 3:
                    break
            if not steps:
                steps.append(
                    PlanStep(
                        label="周期调度",
                        detail=f"{weekday_desc} {hour:02d}:{minute:02d}",
                    )
                )
            return strategy, tuple(steps)
        return "cycle", (PlanStep(label="周期调度", detail="按配置周期在节点本地触发"),)

    if exec_type == "interval":
        raw_interval = payload.get("interval")
        if raw_interval is None:
            raw_interval = payload.get("time")
        try:
            interval_s = int(float(raw_interval))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            interval_s = 0
        raw_count = payload.get("exec_count")
        max_runs = (
            int(raw_count)
            if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count > 0
            else None
        )
        if interval_s > 0:
            preview_count = min(3, max_runs) if max_runs is not None else 3
            for idx in range(1, preview_count + 1):
                trigger_dt = now + timedelta(seconds=interval_s * idx)
                steps.append(
                    PlanStep(
                        label=f"第 {idx} 次计划触发",
                        detail=f"每 {interval_s} 秒触发一次",
                        at=trigger_dt.isoformat(),
                    )
                )
            strategy = f"interval: every {interval_s}s" + (
                f" (limit {max_runs})" if max_runs is not None else ""
            )
            return strategy, tuple(steps)
        return "interval", (PlanStep(label="间隔调度", detail="按固定间隔在节点本地触发"),)

    if exec_type == "date-time":
        raw_ts = payload.get("time")
        if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
            trigger_dt = datetime.fromtimestamp(float(raw_ts), tz=now.tzinfo)
            steps.append(
                PlanStep(
                    label="单次计划触发",
                    detail="指定时间单次执行",
                    at=trigger_dt.isoformat(),
                )
            )
            return "date-time", tuple(steps)
        return "date-time", (PlanStep(label="定时单次调度", detail="按指定时间触发一次"),)

    return exec_type or "schedule", (
        PlanStep(
            label="调度策略",
            detail=f"执行类型：{exec_type or '-'}",
        ),
    )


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
