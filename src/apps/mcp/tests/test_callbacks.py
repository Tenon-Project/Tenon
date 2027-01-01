"""MCP 协议回调层（callbacks）单测：身份失败关闭、分支路由、
危险档 → TaskQueue 入队桥（edge → worker 的 payload 形态 + scope 种子）、
build_server 结构。

回调通常在 SDK 事件循环里执行；这里按 worker 线程先例用 asyncio.run 驱动
（contextvar 随 asyncio.run 捕获的上下文进入协程——与 router 的
set_current_identity → handle_request 继承语义同形）。
"""
from __future__ import annotations

import asyncio
import json
import uuid

import mcp_types as types
import pytest

from src.apps.agent.tools import registry
from src.apps.agent.tools.base import RiskLevel
from src.apps.mcp.services import auth as mcp_auth, callbacks as cb
from src.apps.mcp.services.tasks import ASYNC_RESULT_TTL
from src.apps.mcp.tests import conftest as tc
from src.apps.user_manager.models import User
from src.apps.workers.task_queue import SCOPED_RESULT_TTL_FIELD, TaskQueue

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture(autouse=True)
def _guarded(mcp_tool_guard, mcp_cache):
    """在每条用例前后清空当前 MCP 身份上下文。

    Args:
        mcp_tool_guard: 工具注册表快照保护 fixture。
        mcp_cache: 缓存隔离 fixture。

    Yields:
        ``None``，负责上下文复位。
    """
    mcp_auth.set_current_identity(None)
    yield
    mcp_auth.set_current_identity(None)


def _params(name: str, arguments: dict | None = None) -> types.CallToolRequestParams:
    """构造 ``CallToolRequestParams`` 测试参数。

    Args:
        name: 工具名称。
        arguments: 可选工具参数字典。

    Returns:
        构造好的 MCP 调用请求参数对象。
    """
    return types.CallToolRequestParams(name=name, arguments=arguments or {"value": "cb"})


def _topic(result: types.CallToolResult) -> dict:
    """从 ``CallToolResult`` 首条文本内容反序列化 JSON 对象。

    Args:
        result: MCP 工具调用结果对象。

    Returns:
        解析后的字典；内容为空时返回空字典。
    """
    return json.loads(result.content[0].text) if result.content else {}


class TestFailClosedWithoutIdentity:
    """contextvar 无身份 → 失败关闭（router 已 401；此层绝不阻塞在身份上）。"""

    def test_call_tool_unauthenticated_error_result(self) -> None:
        """验证无身份时调用工具返回 ``unauthenticated`` 错误结果。"""
        mcp_auth.set_current_identity(None)
        result = asyncio.run(cb._on_call_tool(None, _params("cb_read")))
        assert result.is_error is True
        assert _topic(result)["error"] == "unauthenticated"

    def test_list_tools_returns_empty_no_identity(self) -> None:
        """验证无身份时列举工具返回空目录。"""
        mcp_auth.set_current_identity(None)
        result = asyncio.run(cb._on_list_tools(None, None))
        assert isinstance(result, types.ListToolsResult)
        assert result.tools == []

    def test_call_tool_invalid_params_shape(self) -> None:
        """验证参数形态非法时返回 ``invalid_params`` 错误结果。"""
        subject = tc._new_subject("cb-params")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, name="cb-params-key")
        identity = tc._issue_identity(key, subject, level="system")
        mcp_auth.set_current_identity(identity)
        # params 非 CallToolRequestParams 形态（None / 非 params 对象）
        result = asyncio.run(cb._on_call_tool(None, None))
        assert result.is_error is True
        assert _topic(result)["error"] == "invalid_params"


class TestInvalidSchemaBehavior:
    """handler 未注册 → sync 分支 tool_not_found（防枚举）。"""

    @pytest.mark.parametrize("risk", [RiskLevel.READ, RiskLevel.DANGER])
    def test_bad_arguments_return_field_messages_without_dispatch(self, risk):
        subject = tc._new_subject("cb-invalid")
        tc._grant_use_agent(subject)
        key, _ = tc._make_api_key(subject, subject, name="cb-invalid-key")
        mcp_auth.set_current_identity(tc._issue_identity(key, subject, level="system"))
        registry.register_tool_specs(
            tc._GUARD_MODULE, (tc._call_spec("check_fields", risk, handler=tc._danger_handler),),
        )
        before = TaskQueue.queue_length("mcp")
        result = asyncio.run(cb._on_call_tool(None, _params("check_fields", {"value": 1, "other": "private-input"})))
        assert result.is_error
        message = result.content[0].text
        assert not message.startswith("{") and "private-input" not in message
        assert "value must have type string, but received integer" in message
        assert "other is not accepted" in message
        from src.apps.agent.models import AgentToolCall
        audit = AgentToolCall.objects.get(tool_name="check_fields", user_id=subject.pk)
        assert audit.status == "failed" and audit.metadata["mcp_client_id"] == key.client_id
        assert TaskQueue.queue_length("mcp") == before

    def test_stale_row_call_returns_tool_not_found(self) -> None:
        """验证调用未注册工具时返回 ``tool_not_found``。"""
        subject = tc._new_subject("cb-stale")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, name="cb-stale-key")
        identity = tc._issue_identity(key, subject, level="system")
        mcp_auth.set_current_identity(identity)
        result = asyncio.run(cb._on_call_tool(None, _params("cb_ghost")))
        assert result.is_error is True
        assert _topic(result)["error"] == "tool_not_found"


class TestAsyncBranchEnqueueBridge:
    """危险档 → TaskQueue 入队（worker 侧的最后一道闸；此层负责桥）。"""

    def test_danger_tool_enqueues_with_scope_seed(self) -> None:
        """验证高危工具调用立即入队并预先写入 ``scope`` 种子。"""
        subject = tc._new_subject("cb-async")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, name="cb-async-key")
        identity = tc._issue_identity(key, subject, level="system")
        mcp_auth.set_current_identity(identity)
        registry.register_tool_specs(
            tc._GUARD_MODULE,
            (tc._call_spec("cb_danger", RiskLevel.DANGER, handler=tc._danger_handler),),
        )
        result = asyncio.run(cb._on_call_tool(None, _params("cb_danger")))
        # 异步：立即返回 async_task（不执行 handler）
        assert result.is_error is False
        body = _topic(result)
        assert body["type"] == "async_task"
        assert body["task_id"]  # request_id 即 task_id（UUID）
        uuid.UUID(str(body["task_id"]))  # 合法 UUID
        # scope 种子已入队前种下（runner 据 scope 标 running + scoped TTL）
        seeded = TaskQueue.get_result(str(body["task_id"]))
        assert seeded is not None
        assert seeded["status"] == "queued"
        assert seeded["scope"]["client_id"] == key.client_id
        assert seeded["scope"]["subject_user_id"] == int(subject.pk)
        assert seeded["scope"][SCOPED_RESULT_TTL_FIELD] == ASYNC_RESULT_TTL
        # 队列里有这一条（worker 将消费）
        assert TaskQueue.queue_length("mcp") >= 1

    def test_danger_tool_enqueued_payload_shape(self) -> None:
        """入队 payload 键集契约：worker handler 直接消费。"""
        subject = tc._new_subject("cb-shape")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, name="cb-shape-key")
        identity = tc._issue_identity(key, subject, level="system")
        mcp_auth.set_current_identity(identity)
        registry.register_tool_specs(
            tc._GUARD_MODULE,
            (tc._call_spec("cb_danger2", RiskLevel.DANGER, handler=tc._danger_handler),),
        )
        result = asyncio.run(cb._on_call_tool(None, _params("cb_danger2")))
        task_id = str(_topic(result)["task_id"])
        # 出队一条核 payload 键集（消费形态即 worker 输入）
        env = TaskQueue.dequeue("mcp", timeout=2)
        assert env is not None and env["task_id"] == task_id
        payload = env["payload"]
        for field in (
            "request_id", "client_id", "subject_user_id", "tool_name",
            "arguments", "token_jti", "token_scopes", "risk_max",
        ):
            assert field in payload, f"payload 缺 {field}"
        assert payload["request_id"] == task_id
        assert payload["client_id"] == key.client_id
        assert payload["subject_user_id"] == int(subject.pk)
        assert payload["tool_name"] == "cb_danger2"
        assert payload["token_scopes"] == list(identity.token.scopes)
        assert env["idempotency_key"] == f"mcp:{task_id}"

    def test_unknown_tool_async_guard_404s_before_enqueue(self) -> None:
        """未知工具：早拒 tool_not_found（不发队列噪声）——registry 前置 check。"""
        subject = tc._new_subject("cb-404")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, name="cb-404-key")
        identity = tc._issue_identity(key, subject, level="system")
        mcp_auth.set_current_identity(identity)
        before = TaskQueue.queue_length("mcp")
        result = asyncio.run(cb._on_call_tool(None, _params("cb_ghost")))
        assert result.is_error is True
        assert _topic(result)["error"] == "tool_not_found"
        assert TaskQueue.queue_length("mcp") == before  # 未入队

    def test_read_tool_sync_branch_not_enqueued(self) -> None:
        """READ 秒级 → sync 分支执行完毕（不入队）。"""
        subject = tc._new_subject("cb-sync")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, name="cb-sync-key")
        identity = tc._issue_identity(key, subject, level="write")
        mcp_auth.set_current_identity(identity)
        registry.register_tool_specs(
            tc._GUARD_MODULE,
            (tc._call_spec("cb_read", RiskLevel.READ, handler=tc._read_handler),),
        )
        before = TaskQueue.queue_length("mcp")
        try:
            result = asyncio.run(cb._on_call_tool(None, _params("cb_read")))
        finally:
            # sync 分支内走 execute_call（gate finish ORM）——本用例不断言
            # ORM 终态（那是 executor 用例的职责；这里只证路由）
            pass
        assert result.is_error is False
        body = _topic(result)
        assert body.get("echo") == "ok"  # 同步结果（非 async_task）
        assert TaskQueue.queue_length("mcp") == before  # 未入队


class TestGuardPendingResult:
    """团队审批挂起时返回结构化结果与可轮询 task_id。"""

    def test_guard_pending_includes_task_id(self) -> None:
        """验证含 ``request_id`` 的挂起异常输出 ``async_task`` 与 ``task_id``。"""
        pending = mcp_auth.McpGuardPending(
            guard_id="guard-1",
            confirm_url="/guard?request=guard-1",
            request_id="req-1",
        )
        result = cb._guard_pending_result(pending)
        assert result.is_error is False
        body = json.loads(result.content[0].text)
        assert body["status"] == "guard_pending"
        assert body["guard_id"] == "guard-1"
        assert body["confirm_url"] == "/guard?request=guard-1"
        assert body["type"] == "async_task"
        assert body["task_id"] == "req-1"

    def test_guard_pending_without_task_id_stays_protocol_result(self) -> None:
        """验证无 ``request_id`` 的挂起异常不附带 ``task_id`` 字段。"""
        pending = mcp_auth.McpGuardPending(
            guard_id="guard-2",
            confirm_url="/guard?request=guard-2",
        )
        body = json.loads(cb._guard_pending_result(pending).content[0].text)
        assert body["status"] == "guard_pending"
        assert "task_id" not in body


class TestBuildServer:
    """build_server 结构：低层 Server + 指令（step-up / async_task 语义）。"""

    def test_server_name_and_instructions(self) -> None:
        """验证服务名与接入说明包含 step-up 和异步任务语义。"""
        server = cb.build_server()
        assert server.name == "tenon-mcp"
        assert "step-up" in str(server.instructions)
        assert "async_task" in str(server.instructions)

    def test_on_list_tools_bound(self) -> None:
        """验证低层 ``Server`` 已装配请求处理器分派表。"""
        server = cb.build_server()
        # 低层 Server 已将回调挂到请求分派表（handler 非 None）
        handlers = getattr(server, "_request_handlers", None)
        assert handlers is not None
