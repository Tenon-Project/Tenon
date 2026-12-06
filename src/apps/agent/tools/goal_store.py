"""持久目标：跨多次运行追踪"一件要做完的事"。

`AgentRun` 表达"这一轮问答"；`AgentGoal` 表达"帮我把集群升级到 2.0"这种
跨几十轮、可能跨天的目标。没有它，会话结束后没人知道任务到底完成没有。

预算语义（Agent 都容易失控，这是缰绳）：
- `budget_*` 是上限，0 表示不限
- `consumed_*` 是**已用量**，只增不减——记余额会在调预算时跳变，记已用量
  让进度展示始终单调
- 超预算的目标进入 BLOCKED：不是删除，是"停下来等人决定加预算还是放弃"

完成判定必须**显式**：`success_criteria` 由用户/模型在创建时写下（"全部
节点升级完成且健康检查通过"）。没有明确标准的目标会以"感觉做完了"收场。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from django.db import transaction
from django.db.models import F,Sum,Q
from django.db.models.functions import Coalesce
from django.utils import timezone

from src.apps.agent.models import AgentGoal, GoalStatus, AgentSession, SessionState,AgentActivity


@dataclass(frozen=True)
class GoalView:
    """目标的只读投影。

    Attributes
    ----------
    goal_id / objective / status / success_criteria:
        基本字段。
    blocked_reason:
        进入 BLOCKED 的原因。
    budget / consumed:
        预算与已用量的字典。
    remaining_ratio:
        剩余预算比例（各维度取最小者，0~1）；无预算时为 None。
    """

    goal_id: int
    objective: str
    status: str
    success_criteria: str
    blocked_reason: str
    budget: dict[str, int]
    consumed: dict[str, int]
    remaining_ratio: float | None
    version:int=1

    def as_payload(self) -> dict[str, object]:
        """转成工具返回结构。"""
        payload: dict[str, object] = {
            "goal_id": self.goal_id,
            "objective": self.objective,
            "status": self.status,
            "success_criteria": self.success_criteria,
            "budget": self.budget,
            "consumed": self.consumed,
            "version":self.version,
        }
        if self.blocked_reason:
            payload["blocked_reason"] = self.blocked_reason
        if self.remaining_ratio is not None:
            payload["remaining_ratio"] = round(self.remaining_ratio, 3)
        return payload


def create_goal(
    user,
    *,
    session_id: int,
    objective: str,
    success_criteria: str = "",
    budget_tokens: int = 0,
    budget_seconds: int = 0,
    budget_cost_micros: int = 0,
    idempotency_key: str | None = None,
) -> AgentGoal:
    """创建目标。

    Parameters
    ----------
    user:
        归属用户。
    session_id:
        发起会话；目标可以跨会话继续，但要有起点。
    objective:
        目标描述。
    success_criteria:
        完成判定标准。
    budget_tokens / budget_seconds / budget_cost_micros:
        预算上限；0 表示不限。
    idempotency_key:
        幂等键。

    Returns
    -------
    AgentGoal
        新建目标。

    Raises
    ------
    ValueError
        目标描述或完成标准为空时抛出。

    Notes
    -----
    完成标准必填：没有明确标准的目标会以"感觉做完了"收场，这是目标
    管理最常见的失败方式。
    """
    text = str(objective or "").strip()
    if not text:
        raise ValueError("目标描述不能为空")
    criteria = str(success_criteria or "").strip()
    if not criteria:
        raise ValueError(
            "必须写明完成标准（success_criteria）：没有明确判定标准的目标"
            "会以『感觉做完了』收场"
        )

    import hashlib

    key=hashlib.sha256(f"goal:{user.pk}:{session_id}:{idempotency_key}".encode()).hexdigest() if idempotency_key else None
    with transaction.atomic():
        session=AgentSession.objects.select_for_update().filter(pk=session_id,user=user,state=SessionState.OPEN).first()
        if session is None:
            raise ValueError("会话不存在或无权访问")
        if key:
            existing=AgentGoal.objects.filter(user=user,session=session,idempotency_key=key).first()
            if existing is not None:
                if existing.objective!=text or existing.success_criteria!=criteria or (existing.budget_tokens,existing.budget_seconds,existing.budget_cost_micros)!=(budget_tokens,budget_seconds,budget_cost_micros):
                    raise ValueError("相同请求标识对应的目标内容不同")
                return existing
        if AgentGoal.objects.filter(user=user,session=session,status__in=(GoalStatus.ACTIVE,GoalStatus.BLOCKED)).exists():
            raise ValueError("当前会话仍有未结束的目标，请先完成或放弃")
        return AgentGoal.objects.create(
            user=user,session=session,objective=text[:2000],success_criteria=criteria[:2000],
            budget_tokens=max(0,int(budget_tokens)),budget_seconds=max(0,int(budget_seconds)),
            budget_cost_micros=max(0,int(budget_cost_micros)),idempotency_key=key,
        )


def get_goal(user, goal_id: int) -> AgentGoal:
    """按主键取目标并校验归属。

    Raises
    ------
    ValueError
        目标不存在或不属于该用户（同一错误，不泄露存在性）。
    """
    record = AgentGoal.objects.filter(pk=goal_id, user=user).first()
    if record is None:
        raise ValueError(f"目标 {goal_id} 不存在")
    return record


def list_goals(user, *, status: str = "", limit: int = 30, session_id: int | None = None) -> list[AgentGoal]:
    """列出当前用户的目标。

    Parameters
    ----------
    user:
        当前用户。
    status:
        状态过滤；空串表示全部。
    limit:
        条数上限。

    Returns
    -------
    list[AgentGoal]
        按创建时间倒序。
    """
    query = AgentGoal.objects.filter(user=user)
    if session_id is not None:
        query=query.filter(session_id=session_id,session__user=user,session__state=SessionState.OPEN)
    if status:
        if status not in GoalStatus.ALL:
            raise ValueError(
                f"未知状态 {status!r}，可选：{', '.join(sorted(GoalStatus.ALL))}"
            )
        query = query.filter(status=status)
    return list(query.order_by("-created_at", "-id")[:max(1, min(limit, 100))])


def transition_goal(
    user,
    goal_id: int,
    *,
    target: str,
    blocked_reason: str = "",
    result_summary: str = "",
    expected_version:int | None = None,
) -> AgentGoal:
    """推进目标状态。

    合法迁移：
    - active → completed / blocked / abandoned
    - blocked → active（解除阻塞继续）/ abandoned
    - 终态（completed / abandoned）不可再迁移

    Parameters
    ----------
    user:
        当前用户；归属校验在事务内完成。
    goal_id:
        目标主键。
    target:
        目标状态。
    blocked_reason:
        进入 BLOCKED 的原因。
    result_summary:
        完成时的结果摘要（写入 metadata）。

    Returns
    -------
    AgentGoal
        更新后的目标。

    Raises
    ------
    ValueError
        状态未知或迁移非法时抛出。
    """
    if target not in GoalStatus.ALL:
        raise ValueError(
            f"未知状态 {target!r}，可选：{', '.join(sorted(GoalStatus.ALL))}"
        )
    if target == GoalStatus.BLOCKED and not str(blocked_reason or "").strip():
        raise ValueError("进入 blocked 必须写明原因（阻塞在哪、需要什么才能继续）")

    with transaction.atomic():
        record = (
            AgentGoal.objects.select_for_update()
            .filter(pk=goal_id, user=user)
            .first()
        )
        if record is None:
            raise ValueError(f"目标 {goal_id} 不存在")
        if expected_version is not None and record.version!=expected_version:
            raise ValueError("目标已更新，请重新查询后操作")
        if target==GoalStatus.ACTIVE and record.budget_exhausted():
            raise ValueError("预算已耗尽，请放弃该目标后按新的预算建立目标")
        if record.status in GoalStatus.TERMINAL:
            raise ValueError(f"目标已是终态 {record.status}，不能再次迁移")

        allowed: dict[str, frozenset[str]] = {
            GoalStatus.ACTIVE: frozenset({
                GoalStatus.COMPLETED, GoalStatus.BLOCKED, GoalStatus.ABANDONED,
            }),
            GoalStatus.BLOCKED: frozenset({GoalStatus.ACTIVE, GoalStatus.ABANDONED}),
        }
        if target not in allowed.get(record.status, frozenset()):
            raise ValueError(f"不允许从 {record.status} 迁移到 {target}")

        record.status = target
        record.blocked_reason = (
            str(blocked_reason or "").strip() if target == GoalStatus.BLOCKED else ""
        )
        if result_summary:
            metadata = dict(record.metadata or {})
            metadata["result_summary"] = str(result_summary)[:2000]
            record.metadata = metadata
        if target in GoalStatus.TERMINAL:
            record.metadata={**record.metadata,"closed_at":timezone.now().isoformat()}
        record.version = F("version") + 1
        record.save()
        record.refresh_from_db()
    return record


def consume_budget(
    user,
    goal_id: int,
    *,
    tokens: int = 0,
    seconds: int = 0,
    cost_micros: int = 0,
) -> AgentGoal:
    """累加目标已用量，超预算时置 BLOCKED。

    用 `F()` 原子递增：并发消费时读改写会丢更新，目标会"少记"消耗，
    预算上限就形同虚设。

    Parameters
    ----------
    user:
        当前用户。
    goal_id:
        目标主键。
    tokens / seconds / cost_micros:
        本次新增消耗。

    Returns
    -------
    AgentGoal
        更新后的目标；超预算时 status 为 BLOCKED。

    Raises
    ------
    ValueError
        目标不存在、已终态或已阻塞时抛出。
    """
    with transaction.atomic():
        record = (
            AgentGoal.objects.select_for_update()
            .filter(pk=goal_id, user=user)
            .first()
        )
        if record is None:
            raise ValueError(f"目标 {goal_id} 不存在")
        if record.status in GoalStatus.TERMINAL:
            raise ValueError(f"目标已终态（{record.status}），不能再计消耗")
        if record.status == GoalStatus.BLOCKED:
            raise ValueError("目标已因预算阻塞，先决定加预算或放弃")

        AgentGoal.objects.filter(pk=record.pk).update(
            consumed_tokens=F("consumed_tokens") + max(0, int(tokens)),
            consumed_seconds=F("consumed_seconds") + max(0, int(seconds)),
            consumed_cost_micros=F("consumed_cost_micros") + max(0, int(cost_micros)),
        )
        record.refresh_from_db()

    exhausted = record.budget_exhausted()
    if exhausted and record.status == GoalStatus.ACTIVE:
        # 超预算置 BLOCKED 而不是删除：让人决定加预算还是放弃。
        # 用条件更新而不是 transition_goal：两个并发消费方同时越过预算线时
        # 都会看到耗尽，第二个走 transition_goal 会撞"已因预算阻塞"的
        # ValueError——调用方会把它当成失败。条件更新让先到的负责阻塞、
        # 后到的静默通过（0 行受影响 = 别人已阻塞）。
        from src.apps.agent.models import AgentGoal as GoalModel

        moved = GoalModel.objects.filter(
            pk=record.pk, status=GoalStatus.ACTIVE,
        ).update(
            status=GoalStatus.BLOCKED,
            blocked_reason=f"预算已耗尽（{exhausted}），需要人工决定追加或放弃",
        )
        if moved:
            record.status = GoalStatus.BLOCKED
            record.blocked_reason = f"预算已耗尽（{exhausted}），需要人工决定追加或放弃"
    return record


def record_session_usage(user_id:int,session_id:int,*,occurred_at:datetime | None=None)->None:
    """从宿主计量事实重算当前目标消耗，重复回调不会重复计费。"""
    with transaction.atomic():
        stamp=occurred_at or timezone.now()
        goals=AgentGoal.objects.select_for_update().filter(user_id=user_id,session_id=session_id,created_at__lte=stamp).filter(Q(status__in=(GoalStatus.ACTIVE,GoalStatus.BLOCKED))|Q(metadata__closed_at__gte=stamp.isoformat()))
        for goal in goals:
            activities=AgentActivity.objects.filter(user_id=user_id,session_id=session_id).annotate(started=Coalesce("request_started_at","request_finished_at","created_at")).filter(started__gte=goal.created_at)
            if goal.status in GoalStatus.TERMINAL:
                activities=activities.filter(started__lte=datetime.fromisoformat(goal.metadata["closed_at"]))
            totals=activities.aggregate(inputs=Sum("input_tokens"),outputs=Sum("output_tokens"),duration=Sum("duration_ms"),cost=Sum("estimated_cost"))
            goal.consumed_tokens=int(totals["inputs"] or 0)+int(totals["outputs"] or 0)
            goal.consumed_seconds=int(totals["duration"] or 0)//1000
            goal.consumed_cost_micros=int((totals["cost"] or 0)*1000000)
            goal.metadata={**goal.metadata,"usage_source":"host"}
            exhausted=goal.budget_exhausted()
            if exhausted and goal.status==GoalStatus.ACTIVE:
                goal.status=GoalStatus.BLOCKED
                goal.blocked_reason=f"预算已耗尽（{exhausted}）"
            goal.save(update_fields=["consumed_tokens","consumed_seconds","consumed_cost_micros","metadata","status","blocked_reason","updated_at"])


def view_of(record: AgentGoal) -> GoalView:
    """构造目标的只读投影。

    Parameters
    ----------
    record:
        目标实例。允许未保存实例（`pk=None`）——投影不该要求先落库。

    Returns
    -------
    GoalView
        投影；含剩余预算比例。
    """
    budget = {
        "tokens": int(record.budget_tokens),
        "seconds": int(record.budget_seconds),
        "cost_micros": int(record.budget_cost_micros),
    }
    consumed = {
        "tokens": int(record.consumed_tokens),
        "seconds": int(record.consumed_seconds),
        "cost_micros": int(record.consumed_cost_micros),
    }
    ratios: list[float] = []
    for key in ("tokens", "seconds", "cost_micros"):
        if budget[key] > 0:
            ratios.append(max(0.0, 1.0 - consumed[key] / budget[key]))
    return GoalView(
        goal_id=int(record.pk) if record.pk is not None else 0,
        objective=record.objective,
        status=record.status,
        success_criteria=record.success_criteria,
        blocked_reason=record.blocked_reason,
        budget=budget,
        consumed=consumed,
        remaining_ratio=min(ratios) if ratios else None,
        version=record.version,
    )


__all__ = [
    "GoalView",
    "consume_budget",
    "create_goal",
    "get_goal",
    "list_goals",
    "transition_goal",
    "view_of",
]
