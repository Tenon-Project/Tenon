"""工具层测试：注册表、门控、真实节点工具。

重点验证"门控不能被绕过"：
- 系统级操作必须要求二次验证（失败关闭，不是跳过验证）
- 计划模式绝不能拿到写工具
- 工具内部的数据查询必须按最终用户可见范围过滤（跨用户读必须拒绝）

这些是安全边界，不能只测"正常路径能跑"。
"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async

from src.apps.agent.tools import gate, node_data
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolOutcome, ToolSpec
from src.apps.agent.tools.registry import (
    all_tool_specs,
    clear_registry,
    find_tool,
    read_only_tool_names,
    register_tool_specs,
)


@pytest.fixture(autouse=True)
def _restore_tool_registry():
    """本文件多个用例会 `clear_registry()` 后塞入桩工具，用完必须还原。

    工具注册表是**进程全局**字典，不还原的后果是跨文件的顺序依赖：后续
    文件（例如 `tests/security/test_agent_tool_prompt_contract.py`）会看到
    一个被清空又塞了 `r`/`w` 桩的注册表，断言"工具集合完全一致"时直接
    失败；单独跑那些文件却全绿——实测确认过这种"只在组合运行时失败"的
    表现，且在改动前的基线提交上同样失败。

    这里在用例前快照、用例后还原，让本文件对注册表的改动不外泄。
    """
    from src.apps.agent.tools.registry import registered_tools, restore_registry

    saved = dict(registered_tools())
    yield
    restore_registry(saved)


def test_builtin_tools_are_registered():
    """内置工具真的进注册表了，且含只读节点查询。"""
    names = {spec.name for spec in all_tool_specs()}

    assert "node_list" in names
    assert "node_status" in names


def test_find_tool_by_name():
    """按工具名能查到条目。"""
    entry = find_tool("node_list")

    assert entry is not None
    assert entry.module_id == "host.node"
    assert entry.spec.risk_level is RiskLevel.READ


def test_find_unknown_tool_returns_none():
    """未知工具返回 None 而不是抛错。"""
    assert find_tool("does.not.exist") is None


def test_registry_rejects_duplicate():
    """同模块内重名必须拒绝：否则后注册的会静默覆盖前者。"""
    clear_registry()
    spec = ToolSpec(
        name="dup_tool",
        description="重复",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.READ,
    )
    register_tool_specs("test", (spec,))

    with pytest.raises(ValueError, match="重复注册"):
        register_tool_specs("test", (spec,))


def test_registry_rejects_unnamed_tool():
    """无名工具拒绝注册。"""
    clear_registry()
    spec = ToolSpec(
        name="",
        description="无名",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.READ,
    )

    with pytest.raises(ValueError, match="无名工具"):
        register_tool_specs("test", (spec,))


def test_plan_mode_allowed_only_for_read_tools():
    """非只读工具不得标 plan_mode_allowed——计划模式必须严格只读。"""
    with pytest.raises(ValueError, match="只有只读工具"):
        ToolSpec(
            name="write_tool",
            description="写操作",
            parameters_schema={"type": "object", "properties": {}},
            risk_level=RiskLevel.WRITE,
            plan_mode_allowed=True,
        )


def test_read_only_names_excludes_write_tools():
    """只读清单里不含任何写工具。"""
    clear_registry()
    register_tool_specs("test", (
        ToolSpec(
            name="r", description="读", parameters_schema={"type": "object", "properties": {}},
            risk_level=RiskLevel.READ,
        ),
        ToolSpec(
            name="w", description="写", parameters_schema={"type": "object", "properties": {}},
            risk_level=RiskLevel.WRITE,
        ),
    ))

    assert read_only_tool_names() == ("r",)


def _spec(level: RiskLevel, name: str = "t") -> ToolSpec:
    """构造一个指定风险等级的测试工具。"""
    return ToolSpec(
        name=name,
        description="测试",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=level,
    )


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_execute_tool_reports_timeout(superuser):
    """超时转成 TIMEOUT 结果，而不是让运行崩掉。"""
    def slow(args, context):
        """长时间阻塞以触发工具超时。"""
        import time
        time.sleep(5)
        return {}

    spec = ToolSpec(
        name="slow", description="慢", parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.READ, timeout_seconds=1, handler=slow,
    )

    result = await gate.execute_tool(
        spec,
        {},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.TIMEOUT


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_execute_tool_converts_permission_error_to_denied(superuser):
    """工具内部的权限拒绝是正常结果，不当系统错误。"""
    def deny(args, context):
        """直接抛权限错误，模拟工具内部拒绝。"""
        raise PermissionError("无权访问")

    spec = ToolSpec(
        name="deny", description="拒绝", parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.READ, handler=deny,
    )

    result = await gate.execute_tool(
        spec,
        {},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.DENIED
    assert result.payload["error"] == "无权访问"


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_execute_tool_without_handler_fails_explicitly():
    """没有执行函数的工具必须明确失败，不能返回空成功。"""
    spec = _spec(RiskLevel.READ, "no_handler")

    result = await gate.execute_tool(spec, {}, ToolContext(user=None, user_id=0))

    assert result.outcome is ToolOutcome.FAILED
    assert "未实现" in str(result.payload["error"])


@pytest.fixture
def nodes(db):
    """两个节点：一个在线一个离线。"""
    from src.apps.node_manager.models import Node, Node_BaseInfo

    first = Node.objects.create(
        name="tool-node-a", description="", token_hash="h1", token_salt="s1",
    )
    Node_BaseInfo.objects.create(node=first, online=True, system="linux", hostname="host-a")
    second = Node.objects.create(
        name="tool-node-b", description="", token_hash="h2", token_salt="s2",
    )
    Node_BaseInfo.objects.create(node=second, online=False, system="linux", hostname="host-b")
    return first, second


@pytest.fixture
def superuser(db):
    """超级管理员（能看全部节点）。

    项目的超管身份来自 `super_admin` 角色关联，而不是 User 上的布尔字段。
    """
    from src.apps.user_manager.models import User
    from src.tests.security.fixtures import make_user_super_admin

    user = User.objects.create(
        userName="agent_tool_root", password="x", passwordSalt="salt-tool-root",
    )
    make_user_super_admin(user)
    return user


@pytest.mark.django_db
def test_list_nodes_returns_all_for_superuser(nodes, superuser):
    """超管能看到全部节点。"""
    result = node_data.list_nodes(superuser)

    assert result["total"] == 2
    assert {item["name"] for item in result["nodes"]} == {"tool-node-a", "tool-node-b"}


@pytest.mark.django_db
def test_list_nodes_online_only_filters(nodes, superuser):
    """过滤参数 online_only 只返回在线节点。"""
    result = node_data.list_nodes(superuser, online_only=True)

    assert result["total"] == 1
    assert result["nodes"][0]["online"] is True


@pytest.mark.django_db
def test_get_node_detail_for_visible_node(nodes, superuser):
    """可见节点能读到详情，含资源占用。"""
    first, _second = nodes

    detail = node_data.get_node_detail(superuser, str(first.uuid))

    assert detail["name"] == "tool-node-a"
    assert detail["online"] is True
    assert 0 <= detail["cpu_usage"] <= 100


@pytest.mark.django_db
def test_get_node_detail_rejects_invisible_node(nodes, superuser):
    """不可见节点必须拒绝，且错误不区分"不存在"与"不可见"。"""
    with pytest.raises(PermissionError, match="不在当前用户范围内"):
        node_data.get_node_detail(superuser, "00000000-0000-0000-0000-000000000000")


@pytest.mark.django_db
def test_list_nodes_enriches_cluster_names(nodes, superuser):
    """节点列表要把数字分组 id 换成实际集群名，而不是只回 id。

    用户反馈的正是"分组是 id 而不是集群名"：卡片若拿不到名字，模型和
    前端都只能显示裸 group id。
    """
    from src.apps.group.manager.models import Node_Group, NodeGroupMembership

    group = Node_Group.objects.create(name="生产集群", description="")
    first, second = nodes
    NodeGroupMembership.objects.create(node=first, group=group, primary=True)
    NodeGroupMembership.objects.create(node=second, group=group, primary=True)

    result = node_data.list_nodes(superuser)
    rows = {item["name"]: item for item in result["nodes"]}

    assert all(item["group_ids"] == [str(group.pk)] for item in result["nodes"])
    assert all(item["group_names"] == ["生产集群"] for item in result["nodes"])
    assert rows["tool-node-a"]["hostname"] == "host-a"


@pytest.mark.django_db
def test_list_nodes_without_group_shows_no_name(nodes, superuser):
    """未分组的节点 group_names 为空（不回落成 id），卡片据此显示 '-'。"""
    result = node_data.list_nodes(superuser)
    rows = {item["name"]: item for item in result["nodes"]}
    for item in result["nodes"]:
        assert item["group_ids"] == []
        assert item["group_names"] == []
    assert "tool-node-a" in rows


@pytest.mark.django_db
def test_get_node_detail_rejects_non_superuser_without_group_access(nodes):
    """普通用户如果没有任何分组权限，看不到节点。

    这条是安全边界的核心：Agent 不能继承系统管理员权限。
    """
    from src.apps.user_manager.models import User

    ordinary = User.objects.create(
        userName="agent_tool_user", password="x", passwordSalt="salt-tool-user",
    )
    first, _second = nodes

    with pytest.raises(PermissionError):
        node_data.get_node_detail(ordinary, str(first.uuid))


@pytest.mark.django_db
def test_node_tool_handler_rejects_missing_uuid(superuser):
    """缺少 node_uuid 时明确报错，不静默查空。"""
    from src.apps.agent.tools.node import NODE_TOOLS

    status_tool = next(spec for spec in NODE_TOOLS if spec.name == "node_status")

    with pytest.raises(ValueError, match="node_uuid"):
        status_tool.handler({}, ToolContext(user=superuser, user_id=int(superuser.pk)))


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_node_list_tool_uses_context_user_not_args(nodes, superuser):
    """工具用上下文里的用户对象过滤，不信任参数里的身份字段。

    走 `execute_tool` 而不是直接调 handler：真实执行路径会在独立的非事件
    循环线程里跑 handler（ORM 才能用），直接调会撞
    `SynchronousOnlyOperation`，测出来的也不是生产行为。
    """
    from src.apps.agent.tools.node import NODE_TOOLS

    list_tool = next(spec for spec in NODE_TOOLS if spec.name == "node_list")

    # 故意在参数里塞 user_id / is_superuser 试图提权。
    result = await gate.execute_tool(
        list_tool,
        {"user_id": 999, "is_superuser": True},
        ToolContext(user=superuser, user_id=int(superuser.pk), is_superuser=True),
    )

    assert result.outcome is ToolOutcome.FAILED
    assert "additionalProperties" in str(result.payload["error"])
    result=await gate.execute_tool(list_tool,{},ToolContext(user=superuser,user_id=int(superuser.pk),is_superuser=True))
    assert result.outcome is ToolOutcome.SUCCESS
    assert result.payload["total"] == 2


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_node_tool_denied_for_user_without_group_access(nodes):
    """普通用户经工具调用也拿不到节点：权限由工具内部按最终用户过滤。

    这条验证的是"门控之外的执行层也不能越权"——即使调用方绕过权限声明
    直接执行工具，数据层仍按可见范围过滤。
    """
    from src.apps.agent.tools.node import NODE_TOOLS
    from src.apps.user_manager.models import User

    ordinary = await sync_to_async(User.objects.create)(
        userName="agent_tool_plain", password="x", passwordSalt="salt-tool-plain",
    )
    first, _second = nodes
    status_tool = next(spec for spec in NODE_TOOLS if spec.name == "node_status")

    result = await gate.execute_tool(
        status_tool,
        {"node_uuid": str(first.uuid)},
        ToolContext(user=ordinary, user_id=int(ordinary.pk)),
    )

    assert result.outcome is ToolOutcome.DENIED
    # 拒绝原因来自资源鉴权服务，必须点名被拒节点与权限码，便于审计定位。
    assert str(first.uuid) in str(result.payload["error"])
    assert "node.view" in str(result.payload["error"])
