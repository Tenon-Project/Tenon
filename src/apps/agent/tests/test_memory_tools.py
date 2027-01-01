"""记忆系统测试。

核心语义（对应真实失败方式）：
1. **按用户隔离**：跨用户共享等于把 A 的偏好强加给 B
2. **同标识覆盖**：修正走更新原条，不是追加否定句
3. **防污染**：类型/标识/内容长度在存储层强制，不靠模型自觉
"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async

from src.apps.agent.models import AgentMemory, MemoryType
from src.apps.agent.tools import memory_store
from src.apps.agent.tools.base import ToolContext, ToolOutcome
from src.apps.agent.tools.gate import execute_tool
from src.apps.agent.tools.memory import MEMORY_TOOLS
from src.apps.user_manager.models import User


@pytest.fixture
def users(db):
    """两个用户。"""
    first = User.objects.create(
        userName="mem_alice", password="x", passwordSalt="salt-mem-alice",
    )
    second = User.objects.create(
        userName="mem_bob", password="x", passwordSalt="salt-mem-bob",
    )
    return first, second


def _ctx(user) -> ToolContext:
    """构造上下文。"""
    return ToolContext(user=user, user_id=int(user.pk))


@pytest.mark.django_db
def test_save_and_recall_roundtrip(users):
    """保存后按关键词检索命中。"""
    alice, _bob = users
    memory_store.save_memory(
        alice,
        memory_type=MemoryType.FEEDBACK,
        name="no-direct-prod-restart",
        content="用户要求重启生产节点前必须先报影响范围。Why: 上次直接重启导致订单服务中断 20 分钟。",
        description="生产重启要先报影响范围",
    )

    hits = memory_store.recall_memories(alice, query="重启")

    assert len(hits) == 1
    assert hits[0].memory_type == MemoryType.FEEDBACK
    assert "影响范围" in hits[0].content


@pytest.mark.django_db
def test_same_name_overwrites(users):
    """同标识覆盖更新而不是追加——修正走更新原条。"""
    alice, _bob = users
    _first, created_first = memory_store.save_memory(
        alice, memory_type=MemoryType.PROJECT,
        name="cluster-upgrade", content="目标版本 2.0",
    )
    _second, created_second = memory_store.save_memory(
        alice, memory_type=MemoryType.PROJECT,
        name="cluster-upgrade", content="目标版本 2.1（用户改了主意）",
    )

    assert created_first is True
    assert created_second is False
    assert AgentMemory.objects.filter(user=alice).count() == 1
    assert AgentMemory.objects.get(user=alice).content == "目标版本 2.1（用户改了主意）"


@pytest.mark.django_db
def test_memories_are_isolated_per_user(users):
    """A 的记忆 B 看不到。"""
    alice, bob = users
    memory_store.save_memory(
        alice, memory_type=MemoryType.USER,
        name="preferred-language", content="用户偏好中文回复",
    )

    assert memory_store.recall_memories(bob) == []
    # B 用同标识保存的是自己的条目，不影响 A。
    memory_store.save_memory(
        bob, memory_type=MemoryType.USER,
        name="preferred-language", content="Bob prefers English",
    )
    assert AgentMemory.objects.filter(user=alice).count() == 1
    assert AgentMemory.objects.filter(user=bob).count() == 1


@pytest.mark.django_db
def test_forget_is_idempotent_and_scoped(users):
    """删除幂等且只删自己的。"""
    alice, bob = users
    memory_store.save_memory(
        alice, memory_type=MemoryType.REFERENCE,
        name="runbook-link", content="https://docs.example.test/runbook",
    )

    assert memory_store.forget_memory(alice, name="runbook-link") is True
    # 再删一次：幂等。
    assert memory_store.forget_memory(alice, name="runbook-link") is False
    # B 删不到 A 的（已删也不影响他人同名条目）。
    memory_store.save_memory(
        bob, memory_type=MemoryType.REFERENCE,
        name="runbook-link", content="bob 自己的链接",
    )
    assert memory_store.forget_memory(alice, name="runbook-link") is False
    assert AgentMemory.objects.filter(user=bob).exists()


@pytest.mark.django_db
def test_name_normalization(users):
    """标识归一：大写/下划线/空格折叠为 kebab-case。"""
    alice, _bob = users
    record, _created = memory_store.save_memory(
        alice, memory_type=MemoryType.PROJECT,
        name="Cluster Upgrade Plan", content="升级计划",
    )

    assert record.name == "cluster-upgrade-plan"
    # 归一后同名覆盖。
    _r2, created2 = memory_store.save_memory(
        alice, memory_type=MemoryType.PROJECT,
        name="cluster-upgrade-plan", content="升级计划 v2",
    )
    assert created2 is False


def test_name_normalization_rejects_unsluggable():
    """纯中文且无分隔无法归一为 slug，返回空串。"""
    assert memory_store.normalize_name("集群升级计划") == ""


@pytest.mark.django_db
def test_save_rejects_unknown_type_and_empty_content(users):
    """类型与内容在存储层强制，不靠模型自觉。"""
    alice, _bob = users

    with pytest.raises(ValueError, match="未知记忆类型"):
        memory_store.save_memory(
            alice, memory_type="secret", name="x-cache", content="值",
        )
    with pytest.raises(ValueError, match="不能为空"):
        memory_store.save_memory(
            alice, memory_type=MemoryType.PROJECT, name="x-cache", content="  ",
        )
    with pytest.raises(ValueError, match="过长"):
        memory_store.save_memory(
            alice, memory_type=MemoryType.PROJECT,
            name="x-cache", content="y" * (memory_store.MAX_CONTENT_CHARS + 1),
        )
    assert not AgentMemory.objects.exists()


@pytest.mark.django_db
def test_recall_type_filter(users):
    """类型过滤生效。"""
    alice, _bob = users
    memory_store.save_memory(
        alice, memory_type=MemoryType.USER, name="pref-lang", content="中文",
    )
    memory_store.save_memory(
        alice, memory_type=MemoryType.PROJECT, name="upgrade-plan", content="2.1",
    )

    only_user = memory_store.recall_memories(alice, memory_type=MemoryType.USER)

    assert len(only_user) == 1
    assert only_user[0].name == "pref-lang"


def test_memory_update_and_deletion_have_distinct_risks():
    expected = {"memory_recall": "read", "memory_save": "write", "memory_forget": "danger"}
    for spec in MEMORY_TOOLS:
        assert spec.risk_level.value == expected[spec.name]
        assert spec.plan_mode_allowed == (spec.name == "memory_recall")


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_memory_save_tool_rejects_bad_name(users):
    """无法归一的标识明确报错。"""
    alice, _bob = users
    spec = next(item for item in MEMORY_TOOLS if item.name == "memory_save")

    result = await execute_tool(
        spec,
        {"name": "集群升级计划", "content": "升级到 2.1", "memory_type": "project"},
        _ctx(alice),
    )

    assert result.outcome is ToolOutcome.FAILED
    assert "无法归一" in str(result.payload["error"])


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_memory_roundtrip_via_tools(users):
    """工具层全链路：保存 → 检索 → 删除。"""
    alice, _bob = users
    save_spec = next(item for item in MEMORY_TOOLS if item.name == "memory_save")
    recall_spec = next(item for item in MEMORY_TOOLS if item.name == "memory_recall")
    forget_spec = next(item for item in MEMORY_TOOLS if item.name == "memory_forget")

    saved = await execute_tool(
        save_spec,
        {"name": "db-password-rotation", "content": "数据库密码 90 天轮换一次",
         "memory_type": "project", "description": "密码轮换策略"},
        _ctx(alice),
    )
    assert saved.outcome is ToolOutcome.SUCCESS
    assert saved.payload["created"] is True

    recalled = await execute_tool(recall_spec, {"query": "密码"}, _ctx(alice))
    assert recalled.payload["total"] == 1
    assert recalled.payload["list"][0]["name"] == "db-password-rotation"

    forgotten = await execute_tool(forget_spec, {"name": "db-password-rotation"}, _ctx(alice))
    assert forgotten.payload["forgotten"] is True

    empty = await execute_tool(recall_spec, {"query": "密码"}, _ctx(alice))
    assert empty.payload["total"] == 0
