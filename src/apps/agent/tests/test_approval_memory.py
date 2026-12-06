"""会话审批记忆的边界与安全约束。

验证核心口径：**参数纳入键位**（允许重启 A 节点不等于允许重启任意节点）、
**系统级操作永不豁免**、**缓存丢失即重新询问**（fail-closed）。
"""
from __future__ import annotations

import pytest
from django.core.cache import cache
from django.test import override_settings

from src.apps.agent.services import approval_memory


@pytest.fixture(autouse=True)
def _locmem_cache():
    """用本地内存缓存，避免测试依赖 Redis。"""
    with override_settings(CACHES={
        "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"},
    }):
        cache.clear()
        yield
        cache.clear()


def test_remembered_call_is_recognized() -> None:
    """登记过的 (工具, 参数) 组合被识别。"""
    assert approval_memory.is_remembered(31, "reboot_node", {"node_uuid": "n-1"}) is False

    approval_memory.remember(31, "reboot_node", {"node_uuid": "n-1"})

    assert approval_memory.is_remembered(31, "reboot_node", {"node_uuid": "n-1"}) is True


def test_different_arguments_are_not_remembered() -> None:
    """允许一次具体调用不等于允许同类操作——参数是键位的一部分。"""
    approval_memory.remember(32, "reboot_node", {"node_uuid": "n-1"})

    assert approval_memory.is_remembered(32, "reboot_node", {"node_uuid": "n-2"}) is False
    assert approval_memory.is_remembered(32, "shutdown_node", {"node_uuid": "n-1"}) is False


def test_key_order_does_not_matter() -> None:
    """参数键序不同视为同一次调用。

    LLM 每次生成的参数键序可能不同；按原样比对会让记忆永远不命中。
    """
    approval_memory.remember(33, "run_command", {"node": "n-1", "cmd": "ls"})

    assert approval_memory.is_remembered(33, "run_command", {"cmd": "ls", "node": "n-1"}) is True


def test_memory_is_scoped_to_session() -> None:
    """记忆只在本会话有效，不跨会话放大授权。"""
    approval_memory.remember(34, "reboot_node", {"node_uuid": "n-1"})

    assert approval_memory.is_remembered(35, "reboot_node", {"node_uuid": "n-1"}) is False


def test_revoke_clears_all_entries() -> None:
    """用户撤销后全部条目失效。"""
    approval_memory.remember(36, "reboot_node", {"node_uuid": "n-1"})
    approval_memory.remember(36, "run_command", {"cmd": "ls"})

    approval_memory.revoke(36)

    assert approval_memory.is_remembered(36, "reboot_node", {"node_uuid": "n-1"}) is False
    assert approval_memory.is_remembered(36, "run_command", {"cmd": "ls"}) is False


def test_duplicate_remember_does_not_grow_entries() -> None:
    """重复登记同一组合不产生重复条目。"""
    for _ in range(5):
        approval_memory.remember(37, "reboot_node", {"node_uuid": "n-1"})

    assert approval_memory.list_entries(37) == [
        approval_memory.memory_entry("reboot_node", {"node_uuid": "n-1"}),
    ]


def test_entries_are_bounded() -> None:
    """条目数有上限，异常会话不会把缓存值撑爆。"""
    for index in range(260):
        approval_memory.remember(38, "run_command", {"cmd": f"cmd-{index}"})

    assert len(approval_memory.list_entries(38)) <= 200


def test_cache_miss_is_fail_closed() -> None:
    """缓存丢失按"没记住"处理——用户会被再问一次，而不是被放行。"""
    approval_memory.remember(39, "reboot_node", {"node_uuid": "n-1"})
    cache.clear()

    assert approval_memory.is_remembered(39, "reboot_node", {"node_uuid": "n-1"}) is False


def test_system_risk_tool_never_uses_memory() -> None:
    """系统级操作不适用会话记忆：即使登记过也不豁免。

    系统级操作要求审批 + 二次验证，"本会话允许"不能扩大到这个范围。
    """
    from src.apps.agent.models import AgentToolCall
    from src.apps.agent.tools import approval_flow
    from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec

    from src.apps.agent import repositories as repo
    from src.apps.user_manager.models import User

    spec = ToolSpec(
        name="node_reboot",
        description="重启节点",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.SYSTEM,
    )
    # 直接构造上下文：本测试只关心 has_approval 的判定，不跑真实执行。
    context = ToolContext(user=None, user_id=1, session_id=40, run_id=1)

    # 即使有人在缓存里写了条目，系统级工具也必须返回 False。
    approval_memory.remember(40, "node_reboot", {"node_uuid": "n-1"})

    assert approval_flow.has_approval(spec, {"node_uuid": "n-1"}, context) is False


def test_non_system_tool_uses_memory() -> None:
    """非系统级工具在登记后可用记忆免审批。"""
    from src.apps.agent.tools import approval_flow
    from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec

    spec = ToolSpec(
        name="run_command",
        description="执行命令",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.WRITE,
    )
    context = ToolContext(user=None, user_id=1, session_id=41, run_id=1)
    approval_memory.remember(41, "run_command", {"cmd": "ls"})

    assert approval_flow.has_approval(spec, {"cmd": "ls"}, context) is True
    assert approval_flow.has_approval(spec, {"cmd": "rm -rf /"}, context) is False
