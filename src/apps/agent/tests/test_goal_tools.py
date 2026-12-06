"""持久目标与预算测试。

核心验证的是「预算是缰绳」：
- 超预算自动 BLOCKED（不是删除——让人决定追加还是放弃）
- 并发消费不丢更新（`F()` 原子递增；读改写会"少记"消耗，上限形同虚设）
- 完成标准必填（没有明确标准的目标会以"感觉做完了"收场）
- 状态机合法迁移（终态不可逆，blocked 必须带原因）
"""
from __future__ import annotations

import asyncio

import pytest
from asgiref.sync import sync_to_async

from src.apps.agent.models import AgentGoal, GoalStatus
from src.apps.agent.tools import goal_store
from src.apps.agent.tools.base import ToolOutcome
from src.apps.agent.tools.gate import execute_tool
from src.apps.agent.tools.goal import GOAL_TOOLS
from src.apps.user_manager.models import User


@pytest.fixture
def user(db):
    """目标归属用户。"""
    return User.objects.create(
        userName="goal_user", password="x", passwordSalt="salt-goal",
    )


@pytest.fixture
def session_id(user):
    """真实会话主键（AgentGoal.session 是真外键，硬编码 id 会撞约束）。"""
    from src.apps.agent import repositories as repo

    return int(repo.create_session(user, title="目标会话").pk)


def _ctx(user, session_id) -> object:
    """构造上下文（只用到 user 与 session_id）。"""
    from src.apps.agent.tools.base import ToolContext

    return ToolContext(user=user, user_id=int(user.pk), session_id=session_id)


@pytest.mark.django_db
def test_create_requires_success_criteria(user, session_id):
    """完成标准必填：没有判定标准的目标无法验收。"""
    with pytest.raises(ValueError, match="完成标准"):
        goal_store.create_goal(user, session_id=session_id, objective="升级集群")


@pytest.mark.django_db
def test_create_with_idempotency_key(user, session_id):
    """重复幂等键返回同一目标。"""
    first = goal_store.create_goal(
        user, session_id=session_id, objective="升级集群到 2.0",
        success_criteria="全部节点版本为 2.0 且健康检查通过",
        idempotency_key="goal-1",
    )
    second = goal_store.create_goal(
        user, session_id=session_id, objective="升级集群到 2.0",
        success_criteria="全部节点版本为 2.0 且健康检查通过",
        idempotency_key="goal-1",
    )

    assert first.pk == second.pk


@pytest.mark.django_db
def test_view_reports_remaining_ratio(user, session_id):
    """剩余预算比例取各维度的最小值。"""
    record = goal_store.create_goal(
        user, session_id=session_id,
        objective="升级集群到 2.0",
        success_criteria="全部节点版本为 2.0",
        budget_tokens=1000,
        budget_seconds=0,
    )
    goal_store.consume_budget(user, record.pk, tokens=250)

    view = goal_store.view_of(goal_store.get_goal(user, record.pk))

    assert view.remaining_ratio == pytest.approx(0.75)


def test_view_without_budget_has_no_ratio():
    """不限预算时没有剩余比例（None 而不是 1.0 假装有限额）。"""
    record = AgentGoal(
        objective="x", success_criteria="y", status=GoalStatus.ACTIVE,
    )
    view = goal_store.view_of(record)

    assert view.remaining_ratio is None


@pytest.mark.django_db
def test_blocked_requires_reason(user, session_id):
    """进入 blocked 必须写原因：没原因的阻塞没法恢复。"""
    record = goal_store.create_goal(
        user, session_id=session_id, objective="升级集群", success_criteria="全部节点 2.0",
    )

    with pytest.raises(ValueError, match="必须写明原因"):
        goal_store.transition_goal(user, record.pk, target=GoalStatus.BLOCKED)


@pytest.mark.django_db
def test_blocked_to_active_to_completed(user, session_id):
    """blocked → active（解除）→ completed 全链路。"""
    record = goal_store.create_goal(
        user, session_id=session_id, objective="升级集群", success_criteria="全部节点 2.0",
    )
    goal_store.transition_goal(
        user, record.pk, target=GoalStatus.BLOCKED, blocked_reason="等维护窗口",
    )
    resumed = goal_store.transition_goal(user, record.pk, target=GoalStatus.ACTIVE)
    assert resumed.status == GoalStatus.ACTIVE

    done = goal_store.transition_goal(
        user, record.pk, target=GoalStatus.COMPLETED, result_summary="全部完成",
    )
    assert done.status == GoalStatus.COMPLETED
    assert done.metadata["result_summary"] == "全部完成"


@pytest.mark.django_db
def test_terminal_cannot_advance(user, session_id):
    """终态不可再迁移。"""
    record = goal_store.create_goal(
        user, session_id=session_id, objective="升级集群", success_criteria="全部节点 2.0",
    )
    goal_store.transition_goal(user, record.pk, target=GoalStatus.ABANDONED)

    with pytest.raises(ValueError, match="终态"):
        goal_store.transition_goal(user, record.pk, target=GoalStatus.ACTIVE)


@pytest.mark.django_db
def test_illegal_transition_rejected(user, session_id):
    """blocked 不能直接跳 completed（必须先解除阻塞）。"""
    record = goal_store.create_goal(
        user, session_id=session_id, objective="升级集群", success_criteria="全部节点 2.0",
    )
    goal_store.transition_goal(user, record.pk, target=GoalStatus.BLOCKED, blocked_reason="等窗口")

    with pytest.raises(ValueError, match="不允许从"):
        goal_store.transition_goal(user, record.pk, target=GoalStatus.COMPLETED)


@pytest.mark.django_db
def test_budget_exhaustion_blocks_goal(user, session_id):
    """超预算自动 BLOCKED，且写明哪个维度耗尽。"""
    record = goal_store.create_goal(
        user, session_id=session_id,
        objective="升级集群", success_criteria="全部节点 2.0",
        budget_tokens=100,
    )

    updated = goal_store.consume_budget(user, record.pk, tokens=150)

    assert updated.status == GoalStatus.BLOCKED
    assert "tokens" in updated.blocked_reason


@pytest.mark.django_db
def test_consume_rejected_when_already_blocked(user, session_id):
    """已阻塞的目标不能再记消耗——先决定追加还是放弃。"""
    record = goal_store.create_goal(
        user, session_id=session_id,
        objective="升级集群", success_criteria="全部节点 2.0",
        budget_tokens=10,
    )
    goal_store.consume_budget(user, record.pk, tokens=50)

    with pytest.raises(ValueError, match="已因预算阻塞"):
        goal_store.consume_budget(user, record.pk, tokens=5)


@pytest.mark.django_db
def test_consume_accumulates_across_calls(user, session_id):
    """多次消费累加，不丢不重。

    原子性由 `F()` 单语句 UPDATE 的 SQL 语义保证
    （`SET consumed_tokens = consumed_tokens + N` 在一条语句内完成，
    并发下数据库自己保证不丢更新）。SQLite 上用线程竞争只会测出
    数据库锁行为而不是我们的代码，因此这里验证累加语义。
    """
    record = goal_store.create_goal(
        user, session_id=session_id,
        objective="升级集群", success_criteria="全部节点 2.0",
        budget_tokens=100,
    )
    # 第一次：60 < 100，正常记账。
    first = goal_store.consume_budget(user, record.pk, tokens=60)
    assert first.status == GoalStatus.ACTIVE

    # 第二次：总额 120 超过预算，本次记账成功且目标转为 BLOCKED。
    second = goal_store.consume_budget(user, record.pk, tokens=60)
    assert second.status == GoalStatus.BLOCKED

    # 第三次：已阻塞，明确拒绝——先决定追加还是放弃。
    with pytest.raises(ValueError, match="已因预算阻塞"):
        goal_store.consume_budget(user, record.pk, tokens=10)

    refreshed = goal_store.get_goal(user, record.pk)
    assert refreshed.consumed_tokens == 120, "累加丢失"
    assert refreshed.status == GoalStatus.BLOCKED


def test_goal_tools_are_read_level_and_plan_allowed():
    """目标工具全部只读级（改的是目标记录，不是生产系统）。"""
    for spec in GOAL_TOOLS:
        assert spec.risk_level.value == "read"
        assert spec.plan_mode_allowed is True


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_goal_create_tool_rejects_missing_criteria(user, session_id):
    """工具层同样要求完成标准。"""
    spec = next(item for item in GOAL_TOOLS if item.name == "goal_create")

    result = await execute_tool(
        spec, {"objective": "升级集群"}, _ctx(user, session_id),
    )

    assert result.outcome is ToolOutcome.FAILED
    assert "required" in str(result.payload["error"])


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_goal_full_lifecycle_via_tools(user, session_id):
    """工具层跑完整生命周期：建 → 记耗（触发阻塞）→ 查状态。"""
    create_spec = next(item for item in GOAL_TOOLS if item.name == "goal_create")
    status_spec = next(item for item in GOAL_TOOLS if item.name == "goal_status")

    created = await execute_tool(create_spec, {
        "objective": "迁移全部节点到新内核",
        "success_criteria": "30 台节点全部运行新内核且健康检查通过",
        "budget_tokens": 100,
    }, _ctx(user, session_id))
    assert created.outcome is ToolOutcome.SUCCESS
    goal_id = created.payload["goal_id"]

    from src.apps.agent import repositories as repo
    await sync_to_async(repo.create_activity,thread_sensitive=False)(user=user,session_id=session_id,input_tokens=150,output_tokens=50)
    await sync_to_async(goal_store.record_session_usage,thread_sensitive=False)(user.pk,session_id)
    await sync_to_async(goal_store.record_session_usage,thread_sensitive=False)(user.pk,session_id)

    status = await execute_tool(status_spec, {"goal_id": goal_id}, _ctx(user, session_id))
    assert status.payload["status"] == GoalStatus.BLOCKED
    assert status.payload["consumed"]["tokens"] == 200
    assert "goal_consume" not in {spec.name for spec in GOAL_TOOLS}


@pytest.mark.django_db
def test_late_usage_stays_with_terminal_goal_and_does_not_charge_new_goal(user,session_id)->None:
    """请求发起后目标结束，迟到计量仍结算原目标，不污染新目标。"""
    from datetime import timedelta
    from django.utils import timezone
    from src.apps.agent.services.usage import usage_context,record_usage
    from src.apps.core.llm.governance import UsageRecord
    from src.apps.agent.models import AgentActivity

    goal=goal_store.create_goal(user,session_id=session_id,objective="核对计量归属",success_criteria="迟到计量准确",budget_tokens=10)
    started=timezone.now()
    goal_store.transition_goal(user,goal.pk,target=GoalStatus.COMPLETED,result_summary="已核对")
    next_goal=goal_store.create_goal(user,session_id=session_id,objective="另一个独立目标",success_criteria="不重复吸收旧请求")
    record=UsageRecord(provider_key="test",model_name="test",purpose="chat",input_tokens=30,output_tokens=10,streamed=False,latency_ms=1000,finished_at=started+timedelta(seconds=1))
    with usage_context(user_id=user.pk,session_id=session_id): record_usage(record)
    goal.refresh_from_db();next_goal.refresh_from_db()
    assert goal.status==GoalStatus.COMPLETED and goal.consumed_tokens==40
    assert next_goal.consumed_tokens==0
    activity=AgentActivity.objects.get(session_id=session_id)
    assert activity.request_started_at==started
    goal_store.record_session_usage(user.pk,session_id,occurred_at=started)
    goal.refresh_from_db()
    assert goal.consumed_tokens==40
