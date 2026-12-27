"""开发域工具测试。"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async
from django.core.cache import cache

from src.apps.agent.tools import dev_data
from src.apps.agent.tools.base import ToolContext, ToolOutcome
from src.apps.agent.tools.dev import DEV_TOOLS
from src.apps.agent.tools.gate import execute_tool


@pytest.fixture(autouse=True)
def _use_locmem_cache(settings):
    """把缓存切到本地内存实现并清空，避免用例依赖 Redis。"""
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    cache.clear()


@pytest.fixture
def node(db):
    """一个在线节点。"""
    from src.apps.node_manager.models import Node, Node_BaseInfo

    created = Node.objects.create(
        name="dev-node", description="", token_hash="dh", token_salt="ds",
    )
    Node_BaseInfo.objects.create(node=created, online=True, system="linux", hostname="dhost")
    return created


@pytest.fixture
def superuser(db):
    """超级管理员。"""
    from src.apps.user_manager.models import User
    from src.tests.security.fixtures import make_user_super_admin

    user = User.objects.create(
        userName="agent_dev_root", password="x", passwordSalt="salt-dev-root",
    )
    make_user_super_admin(user)
    return user


@pytest.fixture
def dispatched(monkeypatch):
    """捕获同步 gRPC RPC 调用，不连真实网关。"""
    sent: list[dict] = []

    from src.apps.node_manager.rpc import default_command_rpc, default_file_rpc

    def fake_file_action(node_uuid, operation, payload=None, *, actor_user_id=None, request_id=None):
        """记录文件 RPC 的派发消息并返回固定成功结果。"""
        req_id = request_id or (payload or {}).get("request_id") or "file-req-1"
        sent.append({
            "kind": "file",
            "node_uuid": node_uuid,
            "action": f"file_manager:{operation}",
            "operation": operation,
            "payload": dict(payload or {}),
            "request_id": req_id,
            "response_cache_key": f"{dev_data.RESULT_KEY_PREFIX}:{node_uuid}:{req_id}",
            "request_user_id": actor_user_id,
        })
        return {"ok": True, "request_id": req_id, "data": {"files": ["a.py"]}}

    def fake_exec_shell_single(
        node_uuid,
        *,
        request_id="",
        shell="",
        base_path="/",
        timeout_seconds=60,
        capture_stdout=True,
        max_output_lines=10_000,
        actor_user_id=None,
    ):
        """记录 shell 命令的派发消息并返回固定成功结果。"""
        sent.append({
            "kind": "shell",
            "node_uuid": node_uuid,
            "action": "node:exec_shell_single",
            "payload": {
                "request_id": request_id,
                "shell": shell,
                "base_path": base_path,
                "timeout_seconds": timeout_seconds,
                "capture_stdout": capture_stdout,
                "max_output_lines": max_output_lines,
            },
            "request_id": request_id,
            "request_user_id": actor_user_id,
        })
        return {
            "request_id": request_id,
            "status": "completed",
            "exit_code": 0,
            "finished_at": 1700000001,
            "truncated": False,
            "stdout": "hi\n",
            "stderr": "",
            "error": "",
        }

    monkeypatch.setattr(default_file_rpc, "dispatch_file_action", fake_file_action)
    monkeypatch.setattr(default_command_rpc, "exec_shell_single_collect", fake_exec_shell_single)
    return sent


def test_dispatch_file_action_sends_correct_message(node, superuser, dispatched):
    """文件操作的 RPC 动作、载荷与用户 id 都正确。"""
    result = dev_data.dispatch_file_action(
        superuser, str(node.uuid), operation="list", payload={"path": "/tmp"},
    )

    assert result.status == "completed"
    assert len(dispatched) == 1
    message = dispatched[0]
    assert message["action"] == "file_manager:list"
    assert message["payload"]["path"] == "/tmp"
    assert message["request_user_id"] == int(superuser.pk)


def test_dispatch_rejects_unknown_file_operation(node, superuser, dispatched):
    """白名单外的文件操作直接拒绝。"""
    with pytest.raises(ValueError, match="不支持的文件操作"):
        dev_data.dispatch_file_action(
            superuser, str(node.uuid), operation="exec", payload={},
        )

    assert dispatched == []


def test_dispatch_rejects_invisible_node(superuser, dispatched):
    """不可见节点不派发。"""
    with pytest.raises(PermissionError):
        dev_data.dispatch_file_action(
            superuser, "00000000-0000-0000-0000-000000000000", operation="list", payload={},
        )

    assert dispatched == []


def test_dispatch_requires_node_uuid(superuser):
    """缺少 node_uuid 明确报错。"""
    with pytest.raises(ValueError, match="node_uuid"):
        dev_data.dispatch_file_action(superuser, "", operation="list", payload={})


def test_dispatch_command_sends_shell_message(node, superuser, dispatched):
    """命令派发走 gRPC CommandExecutionService.ExecShellSingle。"""
    result = dev_data.dispatch_node_command(
        superuser, str(node.uuid), command="pytest -q", base_path="/srv/app",
        timeout_seconds=120,
    )

    assert result.status == "completed"
    message = dispatched[0]
    assert message["action"] == "node:exec_shell_single"
    assert message["payload"]["shell"] == "pytest -q"
    assert message["payload"]["base_path"] == "/srv/app"
    assert message["payload"]["timeout_seconds"] == 120
    assert message["request_id"]


def test_dispatch_command_clamps_timeout(node, superuser, dispatched):
    """超时被收进 [1, 3600]。"""
    dev_data.dispatch_node_command(
        superuser, str(node.uuid), command="ls", timeout_seconds=99999,
    )

    assert dispatched[0]["payload"]["timeout_seconds"] == 3600


def test_dispatch_command_rejects_empty(node, superuser, dispatched):
    """空命令拒绝。"""
    with pytest.raises(ValueError, match="command"):
        dev_data.dispatch_node_command(superuser, str(node.uuid), command="   ")

    assert dispatched == []


def test_fetch_result_reports_unknown_request(dispatched):
    """找不到派发记录时明确返回 unknown，不伪造成功。"""
    result = dev_data.fetch_result("never-dispatched")

    assert result.status == "unknown"
    assert "已过期" in result.message


def test_fetch_result_completed_returns_data(node, superuser, dispatched):
    """缓存命中时正确读取 completed 结果。"""
    dev_data.dispatch_file_action(
        superuser, str(node.uuid), operation="list", payload={},
    )
    message = dispatched[0]
    cache.set(
        message["response_cache_key"],
        {"status": "completed", "result": {"files": ["a.py", "b.py"]}},
        timeout=60,
    )

    result = dev_data.fetch_result(message["request_id"])

    assert result.status == "completed"
    assert result.result == {"files": ["a.py", "b.py"]}


def test_fetch_result_failure_carries_error(node, superuser, dispatched):
    """失败状态带出错误文本，不静默当成功。"""
    dev_data.dispatch_file_action(
        superuser, str(node.uuid), operation="read", payload={"path": "/nope"},
    )
    message = dispatched[0]
    cache.set(
        message["response_cache_key"],
        {"status": "failed", "error": "文件不存在"},
        timeout=60,
    )

    result = dev_data.fetch_result(message["request_id"])

    assert result.status == "failed"
    assert result.message == "文件不存在"


def test_fetch_shell_command_running_then_completed(node, superuser, dispatched):
    """命令行走命令句柄：完成态带标准输出与退出码。"""
    from src.apps.plugin.core.port_adapters import _command_handle_cache_key

    dev_data.dispatch_node_command(
        superuser, str(node.uuid), command="echo hi", timeout_seconds=30,
    )
    request_id = dispatched[0]["request_id"]
    cache.set(_command_handle_cache_key(request_id), {
        **cache.get(_command_handle_cache_key(request_id)),
        "status": "completed",
        "exit_code": 0,
        "stdout": "hi\n",
        "stderr": "",
    }, timeout=60)

    done = dev_data.fetch_result(request_id)
    assert done.status == "completed"
    assert done.result["exit_code"] == 0
    assert done.result["stdout"].strip() == "hi"


def test_fetch_shell_command_nonzero_exit_is_failed(node, superuser, dispatched):
    """非零退出码判 failed 并带退出码说明。"""
    from src.apps.plugin.core.port_adapters import _command_handle_cache_key

    dev_data.dispatch_node_command(superuser, str(node.uuid), command="false")
    request_id = dispatched[0]["request_id"]
    cache.set(_command_handle_cache_key(request_id), {
        **cache.get(_command_handle_cache_key(request_id)),
        "status": "failed",
        "exit_code": 127,
        "stderr": "command not found\n",
        "error": "command not found",
    }, timeout=60)

    failed = dev_data.fetch_result(request_id)
    assert failed.status == "failed"
    assert failed.result["exit_code"] == 127


def test_fetch_result_requires_request_id():
    """缺少 request_id 明确报错。"""
    with pytest.raises(ValueError, match="request_id"):
        dev_data.fetch_result("")


def test_dev_write_tool_is_approval_gated():
    """文件写入是写操作，不在计划模式可用。"""
    from src.apps.agent.tools.base import RiskLevel

    write_spec = next(item for item in DEV_TOOLS if item.name == "dev_file_write")

    assert write_spec.risk_level is RiskLevel.WRITE
    assert write_spec.plan_mode_allowed is False


def test_dev_read_tools_are_plan_mode_allowed():
    """只读工具可用于计划模式。"""
    from src.apps.agent.tools.base import RiskLevel

    read_specs = [item for item in DEV_TOOLS if item.risk_level is RiskLevel.READ]

    assert read_specs
    assert all(item.plan_mode_allowed for item in read_specs)


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_dev_file_list_tool_dispatches(node, superuser, dispatched):
    """工具层调用正常执行 gRPC RPC。"""
    spec = next(item for item in DEV_TOOLS if item.name == "dev_file_list")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid), "path": "/srv"},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.SUCCESS
    assert result.payload["status"] == "completed"
    assert dispatched[0]["action"] == "file_manager:list"


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_dev_tool_denied_for_invisible_node(node):
    """普通用户对不可见节点调用时被拒。"""
    from src.apps.user_manager.models import User

    ordinary = await sync_to_async(User.objects.create)(
        userName="agent_dev_plain", password="x", passwordSalt="salt-dev-plain",
    )
    spec = next(item for item in DEV_TOOLS if item.name == "dev_file_list")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid)},
        ToolContext(user=ordinary, user_id=int(ordinary.pk)),
    )

    assert result.outcome is ToolOutcome.DENIED
