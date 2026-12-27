"""针对 Docker 与文件域工具的测试。

关键安全边界：**只读工具必须拒绝写操作**。schema 里的 `enum` 只是给 LLM
看的提示，不是安全边界——调用方完全可以绕过 schema 直接传写操作名。
因此 handler 里必须再校验一次。

另一条：同一资源下读写混合（Docker 的 container 既有 list 也有 remove），
风险等级必须按操作定而不是按资源定。
"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async

from django.core.cache import cache

from src.apps.agent.tools import docker_data
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolOutcome
from src.apps.agent.tools.docker import DOCKER_TOOLS, FILE_TOOLS
from src.apps.agent.tools.gate import execute_tool


@pytest.fixture(autouse=True)
def _use_locmem_cache(settings):
    """把缓存切换为本地内存并清空，避免测试依赖 Redis。"""
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    cache.clear()


@pytest.fixture
def node(db):
    """一个在线节点。"""
    from src.apps.node_manager.models import Node, Node_BaseInfo

    created = Node.objects.create(
        name="docker-node", description="", token_hash="kh", token_salt="ks",
    )
    Node_BaseInfo.objects.create(node=created, online=True, system="linux", hostname="khost")
    return created


@pytest.fixture
def superuser(db):
    """超级管理员。"""
    from src.apps.user_manager.models import User
    from src.tests.security.fixtures import make_user_super_admin

    user = User.objects.create(
        userName="agent_docker_root", password="x", passwordSalt="salt-docker-root",
    )
    make_user_super_admin(user)
    return user


@pytest.fixture
def dispatched(monkeypatch):
    """捕获同步 gRPC Docker/File RPC 调用。"""
    sent: list[dict] = []

    from src.apps.node_manager.rpc import default_docker_rpc, default_file_rpc

    def fake_docker(node_uuid, resource, operation, payload=None, *, actor_user_id=None, request_id=None):
        """记录 Docker RPC 派发调用并返回成功结果。"""
        req_id = request_id or (payload or {}).get("request_id") or "docker-req-1"
        sent.append({
            "event_type": "docker_action",
            "action": f"docker:{resource}:{operation}",
            "payload": dict(payload or {}),
            "request_id": req_id,
        })
        return {"ok": True, "request_id": req_id}

    def fake_file(node_uuid, operation, payload=None, *, actor_user_id=None, request_id=None):
        """记录文件 RPC 派发调用并返回成功结果。"""
        req_id = request_id or (payload or {}).get("request_id") or "file-req-1"
        sent.append({
            "event_type": "file_manager_action",
            "action": f"file_manager:{operation}",
            "payload": dict(payload or {}),
            "request_id": req_id,
        })
        return {"ok": True, "request_id": req_id}

    monkeypatch.setattr(default_docker_rpc, "dispatch_action", fake_docker)
    monkeypatch.setattr(default_file_rpc, "dispatch_file_action", fake_file)
    return sent


def test_resource_alias_is_normalized():
    """复数与别名都归一到规范资源名。"""
    assert docker_data.normalize_docker_action("containers", "list") == ("container", "list")
    assert docker_data.normalize_docker_action("stacks", "up") == ("compose", "up")
    assert docker_data.normalize_docker_action("daemon", "get") == ("config", "get")


def test_operation_hyphen_is_normalized():
    """连字符写法归一为下划线（`restart-service` → `restart_service`）。"""
    assert docker_data.normalize_docker_action(
        "config", "restart-service",
    ) == ("config", "restart_service")


def test_unknown_resource_is_rejected():
    """未知资源明确拒绝。"""
    with pytest.raises(ValueError, match="不支持的 Docker 资源"):
        docker_data.normalize_docker_action("gpu", "list")


def test_operation_not_allowed_for_resource_is_rejected():
    """资源存在但操作不属于它时拒绝（image 不能 start）。"""
    with pytest.raises(ValueError, match="不支持操作"):
        docker_data.normalize_docker_action("image", "start")


def test_read_and_write_operations_are_separated():
    """同一资源下读写必须能区分：container 既有 list 也有 remove。"""
    assert docker_data.is_docker_read_operation("list") is True
    assert docker_data.is_docker_read_operation("remove") is False
    assert docker_data.is_docker_read_operation("stop") is False


def test_inspect_tool_is_read_level():
    """工具 docker_inspect 是只读级，可用计划模式。"""
    spec = next(item for item in DOCKER_TOOLS if item.name == "docker_inspect")

    assert spec.risk_level is RiskLevel.READ
    assert spec.plan_mode_allowed is True


def test_operate_tool_is_danger_level():
    """工具 docker_operate 是危险级（删除、停止都在里面）。"""
    spec = next(item for item in DOCKER_TOOLS if item.name == "docker_operate")

    assert spec.risk_level is RiskLevel.DANGER
    assert spec.plan_mode_allowed is False


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_inspect_tool_rejects_write_operation(node, superuser, dispatched):
    """只读工具收到写操作时拒绝，且**不派发**。

    gate 的 schema enum 先在参数校验层拒绝（FAILED）；纵深防御上
    handler 自校验仍在——绕过 gate 直调 handler 也必须拒绝。
    """
    spec = next(item for item in DOCKER_TOOLS if item.name == "docker_inspect")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid), "resource": "container", "operation": "remove",
         "payload": {"container_id": "abc"}},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.FAILED
    assert "operation" in str(result.payload["error"])
    assert dispatched == [], "被拒绝的操作不能派发到节点"

    handler_context = ToolContext(user=superuser, user_id=int(superuser.pk))
    with pytest.raises(PermissionError) as handler_error:
        spec.handler(
            {"node_uuid": str(node.uuid), "resource": "container", "operation": "remove",
             "payload": {"container_id": "abc"}},
            handler_context,
        )
    assert "只接受只读操作" in str(handler_error.value)


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_file_inspect_rejects_write_operation(node, superuser, dispatched):
    """文件只读工具同样拒绝写操作（gate 层 FAILED + handler 纵深拒绝）。"""
    spec = next(item for item in FILE_TOOLS if item.name == "file_inspect")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid), "operation": "delete", "payload": {"path": "/tmp/x"}},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.FAILED
    assert dispatched == []

    handler_context = ToolContext(user=superuser, user_id=int(superuser.pk))
    with pytest.raises(PermissionError):
        spec.handler(
            {"node_uuid": str(node.uuid), "operation": "delete", "payload": {"path": "/tmp/x"}},
            handler_context,
        )


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_inspect_tool_dispatches_read_operation(node, superuser, dispatched):
    """只读操作正常派发。"""
    spec = next(item for item in DOCKER_TOOLS if item.name == "docker_inspect")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid), "resource": "container", "operation": "list"},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.SUCCESS
    assert dispatched[0]["event_type"] == "docker_action"
    assert dispatched[0]["action"] == "docker:container:list"


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_docker_dispatch_uses_whitelisted_action(node, superuser, dispatched):
    """派发的 action 形如 docker:<resource>:<operation>。"""
    spec = next(item for item in DOCKER_TOOLS if item.name == "docker_operate")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid), "resource": "image", "operation": "pull",
         "payload": {"image": "nginx:latest"}},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
        approval_record=_approved(),
    )

    assert result.outcome is ToolOutcome.SUCCESS
    assert dispatched[0]["action"] == "docker:image:pull"
    assert dispatched[0]["payload"]["image"] == "nginx:latest"


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_file_dispatch_uses_whitelisted_action(node, superuser, dispatched):
    """文件派发的 action 形如 file_manager:<operation>。"""
    spec = next(item for item in FILE_TOOLS if item.name == "file_inspect")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid), "operation": "list", "payload": {"path": "/etc"}},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.SUCCESS
    assert dispatched[0]["action"] == "file_manager:list"


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_docker_tool_denied_for_invisible_node(node):
    """普通用户对不可见节点调用被拒。"""
    from src.apps.user_manager.models import User

    ordinary = await sync_to_async(User.objects.create)(
        userName="agent_docker_plain", password="x", passwordSalt="salt-docker-plain",
    )
    spec = next(item for item in DOCKER_TOOLS if item.name == "docker_inspect")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid), "resource": "container", "operation": "list"},
        ToolContext(user=ordinary, user_id=int(ordinary.pk)),
    )

    assert result.outcome is ToolOutcome.DENIED


def _approved():
    """构造一条"已批准"的审批记录（供写工具在测试里绕过审批等待）。

    Returns
    -------
    AgentApproval
        未落库的审批实例，仅用于状态判定。
    """
    from src.apps.agent.models import AgentApproval, ApprovalStatus

    return AgentApproval(status=ApprovalStatus.APPROVED)