"""工具卡注册表测试。

核心验证的是原来的**断链点**：卡片能不能真的被匹配到。插件时代 25 张卡
全部因为没有声明 `toolNames` 而退化成通用卡，从后端侧完全看不出来。
这里对每个已知 operation 断言「能解析出卡片」，漏一个就报错。
"""
from __future__ import annotations

import pytest

from src.apps.agent.tool_card_registry import (
    ToolCardSpec,
    clear_registry,
    describe_tool_cards,
    register_agent_tool_card,
    registered_tool_cards,
    resolve_card_key,
)


@pytest.fixture(autouse=True)
def restore_builtin_cards():
    """每个用例结束后恢复内置卡片。

    多个用例会 `clear_registry()` 做隔离，若不在结束前重建，后续参数化用例
    会看到空注册表——那会让"覆盖度"测试假失败，误导出"映射漏了"的结论。
    """
    yield
    from src.apps.agent.tool_cards_builtin import register_builtin_tool_cards

    clear_registry()
    register_builtin_tool_cards()


def test_register_requires_matcher():
    """既没有工具名、动作标识也没有状态的卡永远匹配不到，属于写错。"""
    with pytest.raises(ValueError, match="必须声明工具名、动作标识或状态"):
        register_agent_tool_card(card_key="EmptyCard")


def test_register_accepts_status_only_card():
    """只按状态匹配的兜底卡是合法的（审批中、网络错误等）。"""
    clear_registry()
    spec = register_agent_tool_card(card_key="FailedCard", statuses=("failed",))

    assert spec.has_matcher is True
    assert resolve_card_key(tool_name="anything") == ""


def test_registered_card_is_frozen_view():
    """注册表对外是只读视图，调用方无法直接改内部字典。"""
    clear_registry()
    register_agent_tool_card(card_key="FrozenCard", tool_names=("t1",))

    view = registered_tool_cards()
    assert isinstance(view, type(registered_tool_cards()))
    with pytest.raises(TypeError):
        view["injected"] = ToolCardSpec(card_key="x", tool_names=("y",))


def test_describe_sorted_by_priority_desc():
    """元数据按优先级倒序下发，前端取第一个匹配即可。"""
    clear_registry()
    register_agent_tool_card(card_key="LowCard", tool_names=("t",), priority=1)
    register_agent_tool_card(card_key="HighCard", tool_names=("t",), priority=10)

    items = describe_tool_cards()

    assert [item["card_key"] for item in items] == ["HighCard", "LowCard"]


def test_describe_never_includes_file_path():
    """下发的元数据不含文件路径。

    卡片位置必须由前端 glob 注册表决定；让后端指定路径等于允许后端把任意
    文件当组件加载。
    """
    clear_registry()
    register_agent_tool_card(card_key="SafeCard", tool_names=("t",))

    item = describe_tool_cards()[0]

    assert set(item) == {
        "card_key", "kind", "tool_names", "operation_ids", "statuses",
        "priority", "label_key",
    }
    assert ".vue" not in str(item)


def test_describe_marks_card_kind_explicitly():
    """卡片类型显式下发，前端不必靠「statuses 非空」之类的隐式约定推断。"""
    clear_registry()
    register_agent_tool_card(card_key="ContentCard", tool_names=("t",))
    register_agent_tool_card(card_key="StatusCard", statuses=("failed",))

    by_key = {item["card_key"]: item["kind"] for item in describe_tool_cards()}

    assert by_key == {"ContentCard": "content", "StatusCard": "status"}


def test_resolve_by_tool_name():
    """按工具名精确匹配。"""
    clear_registry()
    register_agent_tool_card(card_key="ByTool", tool_names=("node_list",))
    register_agent_tool_card(card_key="ByOperation", operation_ids=("list_nodes",))

    assert resolve_card_key(tool_name="node_list") == "ByTool"


def test_resolve_by_operation_id():
    """按动作标识匹配（兼容历史会话里的 operation_id）。"""
    clear_registry()
    register_agent_tool_card(card_key="ByOperation", operation_ids=("list_nodes",))

    assert resolve_card_key(operation_id="list_nodes") == "ByOperation"


def test_tool_name_takes_precedence_over_operation_id():
    """两者都能匹配时优先按工具名，因为它是当前口径。"""
    clear_registry()
    register_agent_tool_card(card_key="ByOperation", operation_ids=("shared",), priority=100)
    register_agent_tool_card(card_key="ByTool", tool_names=("shared",), priority=1)

    # 工具名命中优先，即使优先级更低——优先级只在同类匹配内比较。
    assert resolve_card_key(tool_name="shared", operation_id="shared") == "ByTool"


def test_higher_priority_wins_within_same_kind():
    """同类匹配里取最高优先级。"""
    clear_registry()
    register_agent_tool_card(card_key="Generic", operation_ids=("op",), priority=50)
    register_agent_tool_card(card_key="Specific", operation_ids=("op",), priority=95)

    assert resolve_card_key(operation_id="op") == "Specific"


def test_unmatched_returns_empty_string():
    """没有匹配时返回空串，前端据此退回通用卡（不是抛错）。"""
    clear_registry()
    register_agent_tool_card(card_key="OnlyCard", tool_names=("a",))

    assert resolve_card_key(tool_name="unknown_tool") == ""


#: 旧 ops 模块声明的全部 operation 标识。迁移后工具名与之一致，因此这张
#: 清单同时校验「操作都有卡」与「工具名没漂移」。
_LEGACY_OPERATION_IDS: tuple[str, ...] = (
    "list_nodes",
    "get_node_status",
    "get_node_performance",
    "get_system_maintenance_profile",
    "preflight_system_maintenance",
    "start_system_maintenance",
    "get_system_maintenance_operation",
    "cancel_system_maintenance",
    "get_node_maintenance_mode",
    "enter_node_maintenance_mode",
    "exit_node_maintenance_mode",
    "collect_node_diagnostic",
    "get_node_diagnostic",
    "run_node_network_diagnostic",
    "get_node_network_diagnostic",
    "request_node_maintenance_preview",
    "get_node_maintenance_preview",
    "get_monitoring_data",
    "get_node_alarms",
    "get_cluster_summary",
    "get_disk_usage",
    "get_network_stats",
    "get_process_list",
    "execute_command",
    "get_command_result",
    "list_command_history",
    "reboot_node",
    "shutdown_node",
    "list_files",
    "read_file",
    "upload_file",
    "download_file",
    "delete_file",
    "list_containers",
    "get_container_info",
    "list_images",
    "start_container",
    "stop_container",
    "restart_container",
    "remove_container",
    "remove_image",
    "get_container_logs",
    "list_compose_projects",
    "compose_up",
    "compose_down",
)


@pytest.mark.parametrize("operation_id", _LEGACY_OPERATION_IDS)
def test_every_legacy_operation_resolves_to_a_card(operation_id):
    """每个旧 operation 都能解析到卡片。

    这条参数化测试就是防断链的护栏：插件时代全部失败，现在必须全部通过。
    少数 operation 刻意不配专属卡（如网络诊断、组合项目），它们由同域
    的通用卡承接；若解析为空说明映射表漏了。
    """
    card = resolve_card_key(operation_id=operation_id, tool_name=operation_id)

    assert card, f"{operation_id} 没有任何卡片匹配，前端会退化成通用卡"


def _ensure_registries_populated():
    """确保工具注册表与内置卡片都已就位（幂等）。"""
    from src.apps.agent.tools.builtin import register_builtin_tools
    from src.apps.agent.tools.registry import all_tool_specs
    from src.apps.agent.tool_card_registry import registered_tool_cards as _cards
    from src.apps.agent.tool_cards_builtin import register_builtin_tool_cards

    if not all_tool_specs():
        register_builtin_tools()
    if not _cards():
        register_builtin_tool_cards()


def test_every_llm_visible_tool_name_hits_a_card():
    """P1-9 护栏：LLM 可见工具名必须命中专属卡或显式通用集合。

    工具改名（如 dev_file_list → workspace_* 体系）后若不同步卡片映射，
    调用会退化成通用卡且从后端侧不可见——正是插件时代的原始缺陷。本测试
    要求：每个注册工具名要么被某张卡的 tool_names/operation_ids 命中，
    要么声明在 GENERIC_CARD_TOOL_NAMES（渲染走通用兜底卡的显式契约）。
    """
    from src.apps.agent.tools.registry import all_tool_specs
    from src.apps.agent.tool_cards_builtin import GENERIC_CARD_TOOL_NAMES

    _ensure_registries_populated()
    bound: set[str] = set()
    for spec in describe_tool_cards():
        bound.update(spec["tool_names"])
        bound.update(spec["operation_ids"])

    missing = [
        tool.name
        for tool in all_tool_specs()
        if tool.name not in bound and tool.name not in GENERIC_CARD_TOOL_NAMES
    ]
    assert not missing, (
        "以下 LLM 可见工具名既没有绑定任何工具卡，也不在通用卡集合中，"
        f"前端会静默退化成通用卡：{missing}"
    )


def test_generic_card_tool_names_reference_real_tools():
    """通用集合里的名字必须真实存在于注册工具，防止集合漂移成死名单。"""
    from src.apps.agent.tools.registry import all_tool_specs
    from src.apps.agent.tool_cards_builtin import GENERIC_CARD_TOOL_NAMES

    _ensure_registries_populated()
    real = {tool.name for tool in all_tool_specs()}

    stale = sorted(GENERIC_CARD_TOOL_NAMES - real)
    assert not stale, f"GENERIC_CARD_TOOL_NAMES 含已不存在的工具名：{stale}"


def test_card_tool_names_reference_real_tools():
    """卡片的 tool_names 必须指向真实注册工具（operation_ids 属历史兼容，不校验）。"""
    from src.apps.agent.tools.registry import all_tool_specs
    from src.apps.agent.tool_cards_builtin import GENERIC_CARD_TOOL_NAMES

    _ensure_registries_populated()
    real = {tool.name for tool in all_tool_specs()}

    stale: list[tuple[str, str]] = []
    for spec in describe_tool_cards():
        stale.extend(
            (spec["card_key"], name)
            for name in spec["tool_names"]
            if name not in real and name not in GENERIC_CARD_TOOL_NAMES
        )
    assert not stale, f"工具卡绑定了不存在的工具名：{stale}"


def test_builtin_cards_are_registered():
    """内置卡片真的注册进来了。"""
    from src.apps.agent.tool_cards_builtin import register_builtin_tool_cards

    register_builtin_tool_cards()
    keys = set(registered_tool_cards())

    assert "NodeListToolCard" in keys
    assert "CommandResultToolCard" in keys
    assert len(keys) >= 25


def test_register_builtin_cards_is_idempotent():
    """重复注册不产生重复条目。"""
    from src.apps.agent.tool_cards_builtin import register_builtin_tool_cards

    first = register_builtin_tool_cards()
    second = register_builtin_tool_cards()

    assert second == 0
    assert first >= 0