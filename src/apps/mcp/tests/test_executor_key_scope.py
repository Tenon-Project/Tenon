"""API Key 资源范围（``scope_restrictions``）在 MCP 执行面的收口测试。

覆盖 R08/F05：
- 受限 Key 调用无目标参数的工具（``node_list`` / ``group_list``）时，结果必须
  按 Key 的节点/集群/标签范围收口，**不得**返回主体可见的全量数据；
- 越界单目标仍需被资源门禁拒绝（403 语义）；
- 既无资源目标、又无法枚举结果的自定义工具，受限 Key 一律拒绝（不做
  "无目标就放行全部"的 blanket-allow）；
- 延迟执行路径（worker ``handle_mcp_call_tool``）与同步路径口径一致。

全部用例挂 ``transaction=True``：``execute_call`` 内部在线程池连接上读写
ORM，快照事务隔离下跨连接不可见（同仓 ``test_executor.py`` 的既有结论）。
"""
from __future__ import annotations

import asyncio
import uuid

import pytest

from src.apps.agent.tools import registry
from src.apps.agent.tools.base import RiskLevel
from src.apps.agent.tools.modes import resolve_key_resource_scope
from src.apps.core.api_key.models import ApiKey, _RiskMax
from src.apps.group.manager.models import NodeGroupMembership, Node_Group
from src.apps.mcp.services import catalog as cat, executor as ex
from src.apps.mcp.services.auth import McpAuthError
from src.apps.mcp.services.tasks import ASYNC_RESULT_TTL, handle_mcp_call_tool
from src.apps.mcp.tests import conftest as tc
from src.apps.node_manager.models import Node, Node_Tag
from src.apps.permission_manager.services import PermissionSeedService
from src.apps.user_manager.models import User
from src.apps.workers.task_queue import TaskQueue

pytestmark = pytest.mark.django_db(transaction=True)


def _run(coro):
    """在同步测试入口驱动异步编排协程（与 worker 线程 ``asyncio.run`` 同形）。

    Args:
        coro: 待执行的协程对象。

    Returns:
        协程返回值。
    """
    return asyncio.run(coro)


@pytest.fixture(autouse=True)
def _guarded(mcp_tool_guard, mcp_cache):
    """自动启用注册表快照保护与缓存隔离。

    Args:
        mcp_tool_guard: 工具注册表快照保护 fixture。
        mcp_cache: 缓存隔离 fixture。

    Returns:
        二元组 ``(mcp_tool_guard, mcp_cache)``。
    """
    return (mcp_tool_guard, mcp_cache)


def _super_subject() -> User:
    """创建真超管主体（可见全部节点），用于证明收口来自 API Key 范围。

    Returns:
        已授予超管权限的 ``User`` 实例。
    """
    PermissionSeedService().sync_tables(apply_default_groups=True)
    user = tc._new_subject(f"kscope_{uuid.uuid4().hex[:8]}")
    tc._super_admin(user)
    from src.apps.core.authz.resource import invalidate_resource_authz_cache

    invalidate_resource_authz_cache(immediate=True)
    return user


def _node(name: str, creator: User) -> Node:
    """创建测试节点（无需上线即可被列表工具读取）。

    Args:
        name: 节点名称。
        creator: 创建者用户实例。

    Returns:
        新创建的 ``Node`` 实例。
    """
    return Node.objects.create(
        uuid=uuid.uuid4(),
        name=name,
        token_hash=f"hash_{uuid.uuid4().hex[:10]}",
        token_salt=f"salt_{uuid.uuid4().hex[:10]}",
        creator=creator,
    )


def _group(name: str, creator: User, nodes: tuple[Node, ...] = ()) -> Node_Group:
    """创建节点组并将指定节点挂为静态成员。

    Args:
        name: 节点组名称。
        creator: 节点组负责人用户实例。
        nodes: 需加入该组的节点元组。

    Returns:
        新创建的 ``Node_Group`` 实例。
    """
    group = Node_Group.objects.create(name=name, description="", leader=creator)
    for node in nodes:
        NodeGroupMembership.objects.create(node=node, group=group)
    return group


def _key_with_scope(subject: User, scope: dict) -> ApiKey:
    """创建携带资源范围白名单的测试凭据（``risk_max=system``）。

    Args:
        subject: 凭据执行主体用户。
        scope: 资源范围约束字典。

    Returns:
        刷新后的 ``ApiKey`` 实例。
    """
    key, _plain = tc._make_api_key(
        subject, subject, risk_max=_RiskMax.SYSTEM, name=f"kscope-{uuid.uuid4().hex[:8]}"
    )
    key.scope_restrictions = dict(scope)
    key.save(update_fields=["scope_restrictions"])
    return ApiKey.objects.get(pk=key.pk)


def _identity(key: ApiKey):
    """签发指定凭据的 system 档 MCP 身份。

    Args:
        key: 目标 ``ApiKey`` 实例。

    Returns:
        解析后的 ``McpAuthIdentity`` 对象。
    """
    return tc._issue_identity(key, key.subject_user, level=_RiskMax.SYSTEM)


def _rows(subject: User) -> tuple:
    """按主体与 system 档计算当前目录行（含宿主内置工具）。

    Args:
        subject: 执行主体用户。

    Returns:
        工具投影行元组。
    """
    return cat.list_tools(
        subject_user_id=int(subject.pk),
        token_level=_RiskMax.level(_RiskMax.SYSTEM),
        risk_max_level=_RiskMax.level(_RiskMax.SYSTEM),
    )


def _node_names(payload: dict) -> list[str]:
    """从 ``node_list`` 结果中提取排序后的节点名列表。

    Args:
        payload: ``node_list`` 工具返回载荷。

    Returns:
        排序后的节点名称列表。
    """
    return sorted(str(row.get("name") or "") for row in payload.get("nodes") or [])


class TestResolveKeyResourceScope:
    """范围字典归一。"""

    def test_empty_and_garbage_are_unrestricted(self) -> None:
        """验证空值与非法范围配置均被视为未受限。"""
        assert resolve_key_resource_scope(None).restricted is False
        assert resolve_key_resource_scope({}).restricted is False
        assert resolve_key_resource_scope({"node_uuids": []}).restricted is False
        assert resolve_key_resource_scope({"node_uuids": "not-a-list"}).restricted is False

    def test_values_are_normalized(self) -> None:
        """验证节点、集群与标签范围值会被去空并统一转为字符串集合。"""
        scope = resolve_key_resource_scope(
            {"node_uuids": [" a ", "b"], "group_ids": [3], "tag_ids": ["7"]}
        )
        assert scope.restricted is True
        assert scope.node_uuids == frozenset({"a", "b"})
        assert scope.group_ids == frozenset({"3"})
        assert scope.tag_ids == frozenset({"7"})


class TestNodeEnumerationScope:
    """``node_list`` / ``group_list`` 必须按 Key 范围收口。"""

    def test_node_scoped_key_sees_only_its_nodes(self) -> None:
        """验证按节点 UUID 受限的 Key 只能看到白名单节点。"""
        subject = _super_subject()
        alpha = _node(f"alpha-{uuid.uuid4().hex[:6]}", subject)
        beta = _node(f"beta-{uuid.uuid4().hex[:6]}", subject)
        other = _node(f"other-{uuid.uuid4().hex[:6]}", subject)
        _group(f"grp-ab-{uuid.uuid4().hex[:6]}", subject, (alpha, beta))

        key = _key_with_scope(subject, {"node_uuids": [str(alpha.uuid)]})
        result = _run(
            ex.execute_call(
                identity=_identity(key), rows=_rows(subject), name="node_list", args={}
            )
        )
        payload = dict(result.payload or {})
        assert _node_names(payload) == [alpha.name]
        assert payload["total"] == 1
        assert str(beta.uuid) not in {row["uuid"] for row in payload["nodes"]}
        assert str(other.uuid) not in {row["uuid"] for row in payload["nodes"]}

    def test_group_scoped_key_expands_to_member_nodes(self) -> None:
        """验证按节点组受限的 Key 会正确展开为组内成员节点。"""
        subject = _super_subject()
        alpha = _node(f"alpha-{uuid.uuid4().hex[:6]}", subject)
        beta = _node(f"beta-{uuid.uuid4().hex[:6]}", subject)
        outsider = _node(f"outsider-{uuid.uuid4().hex[:6]}", subject)
        group = _group(f"grp-{uuid.uuid4().hex[:6]}", subject, (alpha, beta))

        key = _key_with_scope(subject, {"group_ids": [int(group.pk)]})
        result = _run(
            ex.execute_call(
                identity=_identity(key), rows=_rows(subject), name="node_list", args={}
            )
        )
        payload = dict(result.payload or {})
        assert _node_names(payload) == sorted([alpha.name, beta.name])
        assert str(outsider.uuid) not in {row["uuid"] for row in payload["nodes"]}

    def test_tag_scoped_key_expands_to_tagged_nodes(self) -> None:
        """验证按标签受限的 Key 会正确展开为带标签节点。"""
        subject = _super_subject()
        tagged = _node(f"tagged-{uuid.uuid4().hex[:6]}", subject)
        plain = _node(f"plain-{uuid.uuid4().hex[:6]}", subject)
        tag = Node_Tag.objects.create(tag_name=f"tag-{uuid.uuid4().hex[:6]}")
        tagged.tags.add(tag)

        key = _key_with_scope(subject, {"tag_ids": [int(tag.pk)]})
        result = _run(
            ex.execute_call(
                identity=_identity(key), rows=_rows(subject), name="node_list", args={}
            )
        )
        payload = dict(result.payload or {})
        assert _node_names(payload) == [tagged.name]
        assert str(plain.uuid) not in {row["uuid"] for row in payload["nodes"]}

    def test_group_list_is_scoped_and_counts_only_visible_nodes(self) -> None:
        """验证 ``group_list`` 仅返回范围内的组且节点计数仅含可见节点。"""
        subject = _super_subject()
        alpha = _node(f"alpha-{uuid.uuid4().hex[:6]}", subject)
        beta = _node(f"beta-{uuid.uuid4().hex[:6]}", subject)
        group_ab = _group(f"grp-ab-{uuid.uuid4().hex[:6]}", subject, (alpha, beta))
        group_beta = _group(f"grp-b-{uuid.uuid4().hex[:6]}", subject, (beta,))

        key = _key_with_scope(subject, {"node_uuids": [str(alpha.uuid)]})
        result = _run(
            ex.execute_call(
                identity=_identity(key), rows=_rows(subject), name="group_list", args={}
            )
        )
        payload = dict(result.payload or {})
        groups = {int(row["group_id"]): int(row["node_count"]) for row in payload["groups"]}
        assert int(group_ab.pk) in groups
        assert int(group_beta.pk) not in groups
        assert groups[int(group_ab.pk)] == 1

    def test_out_of_scope_single_target_is_denied(self) -> None:
        """验证受限 Key 访问范围外单目标返回 403，范围内目标正常放行。"""
        subject = _super_subject()
        alpha = _node(f"alpha-{uuid.uuid4().hex[:6]}", subject)
        beta = _node(f"beta-{uuid.uuid4().hex[:6]}", subject)

        key = _key_with_scope(subject, {"node_uuids": [str(alpha.uuid)]})
        with pytest.raises(McpAuthError) as captured:
            _run(
                ex.execute_call(
                    identity=_identity(key),
                    rows=_rows(subject),
                    name="node_status",
                    args={"node_uuid": str(beta.uuid)},
                )
            )
        assert captured.value.status_code == 403
        # 范围内节点照常可读（证明拒绝来自范围而不是整条链路坏掉）
        ok = _run(
            ex.execute_call(
                identity=_identity(key),
                rows=_rows(subject),
                name="node_status",
                args={"node_uuid": str(alpha.uuid)},
            )
        )
        assert dict(ok.payload or {})["uuid"] == str(alpha.uuid)


class TestUnscopableToolRefused:
    """既无目标参数又不能枚举结果的自定义工具，受限 Key 必须拒绝。"""

    def test_restricted_key_cannot_call_target_less_custom_tool(self) -> None:
        """验证无目标参数且不可枚举的自定义工具会被受限 Key 拒绝。"""
        subject = _super_subject()
        node = _node(f"alpha-{uuid.uuid4().hex[:6]}", subject)
        spec = tc._call_spec("kscope_plain_read", RiskLevel.READ, handler=tc._read_handler)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))

        unrestricted = _key_with_scope(subject, {})
        allowed = _run(
            ex.execute_call(
                identity=_identity(unrestricted),
                rows=_rows(subject),
                name=spec.name,
                args={"value": "probe"},
            )
        )
        assert allowed.outcome.value == "success"

        restricted = _key_with_scope(subject, {"node_uuids": [str(node.uuid)]})
        with pytest.raises(McpAuthError) as captured:
            _run(
                ex.execute_call(
                    identity=_identity(restricted),
                    rows=_rows(subject),
                    name=spec.name,
                    args={"value": "probe"},
                )
            )
        assert captured.value.status_code == 403
        assert "无法按 API Key 资源范围" in str(captured.value.description)


class TestDeferredScopeParity:
    """worker 延迟执行与同步路径口径一致。"""

    def test_worker_path_returns_scoped_node_list(self) -> None:
        """验证 worker 异步路径返回的 ``node_list`` 同样按 Key 范围收口。"""
        subject = _super_subject()
        alpha = _node(f"alpha-{uuid.uuid4().hex[:6]}", subject)
        beta = _node(f"beta-{uuid.uuid4().hex[:6]}", subject)
        key = _key_with_scope(subject, {"node_uuids": [str(alpha.uuid)]})

        request_id = str(uuid.uuid4())
        payload = {
            "request_id": request_id,
            "client_id": key.client_id,
            "subject_user_id": int(subject.pk),
            "tool_name": "node_list",
            "arguments": {},
            "token_jti": f"jti_{uuid.uuid4().hex[:8]}",
            "token_scopes": ["mcp:read", "mcp:write", "mcp:danger", "mcp:system"],
            "risk_max": key.risk_max,
        }
        handle_mcp_call_tool(payload)
        result = TaskQueue.get_result(request_id)
        assert isinstance(result, dict)
        assert result["status"] == "ok"
        nodes = list(dict(result["result"]).get("nodes") or [])
        assert [str(row.get("name") or "") for row in nodes] == [alpha.name]
        assert str(beta.uuid) not in {row["uuid"] for row in nodes}
        TaskQueue.delete_result(request_id)

    def test_worker_path_refuses_unscopable_tool(self) -> None:
        """验证 worker 异步路径同样拒绝无法按范围收口的工具。"""
        subject = _super_subject()
        node = _node(f"alpha-{uuid.uuid4().hex[:6]}", subject)
        spec = tc._call_spec("kscope_plain_read", RiskLevel.READ, handler=tc._read_handler)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        key = _key_with_scope(subject, {"node_uuids": [str(node.uuid)]})

        request_id = str(uuid.uuid4())
        payload = {
            "request_id": request_id,
            "client_id": key.client_id,
            "subject_user_id": int(subject.pk),
            "tool_name": spec.name,
            "arguments": {"value": "probe"},
            "token_jti": f"jti_{uuid.uuid4().hex[:8]}",
            "token_scopes": ["mcp:read", "mcp:write", "mcp:danger", "mcp:system"],
            "risk_max": key.risk_max,
        }
        handle_mcp_call_tool(payload)
        result = TaskQueue.get_result(request_id)
        assert isinstance(result, dict)
        assert result["status"] == "denied"
        assert "范围" not in str(result.get("result") or {})
        TaskQueue.delete_result(request_id)


__all__ = [
    "ASYNC_RESULT_TTL",
    "TestDeferredScopeParity",
    "TestNodeEnumerationScope",
    "TestResolveKeyResourceScope",
    "TestUnscopableToolRefused",
]
