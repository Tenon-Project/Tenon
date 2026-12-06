"""开发域工具测试。

dev 的工具是「派发 → 取结果」两步式：派发只保证消息发出，结果要再查。
测试因此重点覆盖：
- 派发前必须校验节点可见（越权节点不能派发）
- 文件操作名必须在白名单内（防止把任意 action 拼进消息）
- 结果未就绪时如实返回 pending，不伪造成功

节点侧的真实执行不在本仓库，因此这里不 mock 节点，只验证「宿主发出的
消息正确」与「结果读取的状态机正确」。
"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async
from django.core.cache import cache

from src.apps.agent.tools import dev_data
from src.apps.agent.tools.base import ToolContext, ToolOutcome
from src.apps.agent.tools.dev import DEV_TOOLS
from src.apps.agent.tools.gate import execute_tool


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
    """捕获派发出去的消息，不真的走 channel layer。"""
    sent: list[dict] = []

    from src.apps.core.realtime.node_command_bus import NodeCommandBus

    def fake_send(self, message):
        sent.append({
            "node_uuid": message.node_uuid,
            "event_type": message.event_type,
            "action": message.action,
            "payload": message.payload,
            "request_id": message.request_id,
            "response_cache_key": message.response_cache_key,
            "request_user_id": message.request_user_id,
        })
        from src.apps.core.contracts.node_commands import NodeCommandResult

        return NodeCommandResult(request_id=message.request_id, status="sent")

    monkeypatch.setattr(NodeCommandBus, "send_channel_message_sync", fake_send)
    return sent


def test_dispatch_file_action_sends_correct_message(node, superuser, dispatched):
    """文件操作的消息类型、action、用户 id 都正确。"""
    result = dev_data.dispatch_file_action(
        superuser, str(node.uuid), operation="list", payload={"path": "/tmp"},
    )

    assert result.status == "dispatched"
    assert len(dispatched) == 1
    message = dispatched[0]
    assert message["event_type"] == "file_manager_action"
    assert message["action"] == "file_manager:list"
    assert message["payload"]["path"] == "/tmp"
    # 最终用户 id 必须写进消息，节点侧据此二次校验。
    assert message["request_user_id"] == int(superuser.pk)


def test_dispatch_rejects_unknown_file_operation(node, superuser, dispatched):
    """白名单外的文件操作直接拒绝，不把任意 action 拼进消息。"""
    with pytest.raises(ValueError, match="不支持的文件操作"):
        dev_data.dispatch_file_action(
            superuser, str(node.uuid), operation="exec", payload={},
        )

    assert dispatched == []


def test_dispatch_rejects_invisible_node(superuser, dispatched):
    """不可见节点不派发（避免对别人的节点下发指令）。"""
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
    """命令派发走 send.message + node:exec_shell_single（节点真实注册的 action）。"""
    result = dev_data.dispatch_node_command(
        superuser, str(node.uuid), command="pytest -q", base_path="/srv/app",
        timeout_seconds=120,
    )

    assert result.status == "dispatched"
    message = dispatched[0]
    # 通道事件名必须是 node_client consumer 已绑定的方法名（send.message），
    # 写入非法事件名（如历史上的 node_shell）会让节点连接被 ValueError 杀死。
    assert message["event_type"] == "send.message"
    assert message["action"] == "node:exec_shell_single"
    assert message["payload"]["shell"] == "pytest -q"
    assert message["payload"]["base_path"] == "/srv/app"
    assert message["payload"]["timeout_seconds"] == 120
    # 结果回收接中性命令句柄存储（与插件命令端口同一 sink）。
    assert message["request_id"]


def test_dispatch_command_clamps_timeout(node, superuser, dispatched):
    """超时被收进 [1, 3600]（node:exec_shell_single 的节点侧上限）。"""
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


def test_fetch_result_pending_when_node_has_not_replied(node, superuser, dispatched):
    """节点还没回时返回 pending。"""
    dev_data.dispatch_file_action(
        superuser, str(node.uuid), operation="list", payload={},
    )

    result = dev_data.fetch_result(dispatched[0]["request_id"])

    assert result.status == "pending"
    assert result.result is None


def test_fetch_result_completed_returns_data(node, superuser, dispatched):
    """节点回了结果时返回数据。"""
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
    """节点报错时带出错误文本，不静默当成功。"""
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
    """shell 命令走命令句柄：running 时 pending，完成后带 stdout/exit_code。"""
    from src.apps.plugin.core.port_adapters import _command_handle_cache_key

    result = dev_data.dispatch_node_command(
        superuser, str(node.uuid), command="echo hi", timeout_seconds=30,
    )
    request_id = dispatched[0]["request_id"]

    # 派发后句柄预建为 running → fetch 报 pending（而非 pending-无数据）。
    assert dev_data.fetch_result(request_id).status == "pending"

    # 节点 completed handler 把终态写回同一句柄键。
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
    """工具层调用能真的派发出去。"""
    spec = next(item for item in DEV_TOOLS if item.name == "dev_file_list")

    result = await execute_tool(
        spec,
        {"node_uuid": str(node.uuid), "path": "/srv"},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.SUCCESS
    assert result.payload["status"] == "dispatched"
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


@pytest.mark.django_db(transaction=True)
def test_fetch_result_reads_node_bridge_structure(node, superuser, dispatched):
    """节点结果桥写入的 {result: {ok, ...}} 结构能读成 completed。

    真实链路（节点回传 → file_manager_bridge.handle_result → cache）写的
    是 ``{request_id, node_uuid, result: {request_id, action, ok, data}}``，
    没有外层 ``status``。fetch_result 必须认这种结构，否则异步 dev 工具
    的结果永远是 pending——派发得出去、取不回来。
    """
    sent = dispatched
    result = dev_data.dispatch_file_action(
        superuser, str(node.uuid), operation="list", payload={"path": "/tmp"},
    )
    assert len(sent) == 1
    response_key = sent[0]["response_cache_key"]

    # 按 file_manager_bridge.handle_result 的真实结构写入
    cache.set(response_key, {
        "request_id": result.request_id,
        "node_uuid": str(node.uuid),
        "result": {"request_id": result.request_id, "action": "list", "ok": True, "data": {"entries": [{"name": "a.txt"}]}},
    }, timeout=60)

    fetched = dev_data.fetch_result(result.request_id)
    assert fetched.status == "completed"
    assert fetched.result["ok"] is True
    assert fetched.result["data"]["entries"][0]["name"] == "a.txt"


@pytest.mark.django_db(transaction=True)
def test_fetch_result_reads_node_bridge_failure(node, superuser, dispatched):
    """节点报告 ok=False 时读成 failed，不当成 pending 卡住。"""
    result = dev_data.dispatch_file_action(
        superuser, str(node.uuid), operation="read", payload={"path": "/x"},
    )
    response_key = dispatched[0]["response_cache_key"]
    cache.set(response_key, {
        "request_id": result.request_id,
        "result": {"request_id": result.request_id, "action": "read", "ok": False, "error": "路径不存在"},
    }, timeout=60)
    fetched = dev_data.fetch_result(result.request_id)
    assert fetched.status == "failed"
    assert "路径不存在" in fetched.message
