"""WebSocket 聊天的端到端测试。

用进程内 HTTP 上游 + 真实 WS 连接，验证：
1. 建连时校验会话归属
2. 发消息后能收到流式增量与完成事件
3. 用户消息与助手回答都落库
4. 跨用户连接被拒

不用 mock 掉 consumer 或 service：那样会把链路断开的地方掩盖掉。上游用
本进程内起的一次性 HTTP 服务，避免依赖 /tmp 下的外部脚本或真实网关。
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from asgiref.sync import sync_to_async
from channels.testing import WebsocketCommunicator

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMessage
from src.apps.user_manager.models import User

STUB_ANSWER = "流式的回答"
STUB_PORT = 19998


class _OpenAIStubHandler(BaseHTTPRequestHandler):
    """最小 OpenAI 兼容 chat.completions 流式响应。"""

    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 接口
        """返回两条 SSE 增量与结束标记。"""
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        chunks = [
            {"id": "chatcmpl-stub", "object": "chat.completion.chunk",
             "choices": [{"index": 0, "delta": {"role": "assistant", "content": STUB_ANSWER[:2]}}]},
            {"id": "chatcmpl-stub", "object": "chat.completion.chunk",
             "choices": [{"index": 0, "delta": {"content": STUB_ANSWER[2:]}, "finish_reason": "stop"}]},
        ]
        body = "".join(f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n" for chunk in chunks)
        body += "data: [DONE]\n\n"
        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args) -> None:
        """静默访问日志，避免污染测试输出。"""


@pytest.fixture
def llm_stub():
    """在固定端口起一次性上游，测试结束立即关闭。"""
    server = ThreadingHTTPServer(("127.0.0.1", STUB_PORT), _OpenAIStubHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield STUB_PORT
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def chat_user(db):
    """带唯一盐的用户。"""
    from src.tests.security.fixtures import grant_user_codes

    user = User.objects.create(
        userName="agent_ws_user", password="x", passwordSalt="salt-ws-user",
    )
    grant_user_codes(user, "useAgent", group_key="websocket-test-user", group_name="WebSocket 测试")
    return user


@pytest.fixture
def provider(db, llm_stub):
    """指向进程内 stub 上游的供应商。"""
    from src.apps.core.llm.models import LLMProvider
    from src.apps.core.llm.providers import (
        LLMProviderCredentialService,
        LLMProviderRepository,
        validate_models,
    )

    LLMProvider.objects.filter(provider_key="ws-test").delete()
    LLMProviderCredentialService.store("ws-test", "sk-mock")
    created = LLMProviderRepository.create(
        provider_key="ws-test",
        display_name="WS 测试",
        connector_id="openai-compatible",
        base_url=f"http://127.0.0.1:{llm_stub}",
        is_default=True,
        enabled=True,
        models=validate_models([{"name": "mock-chat", "context_window": 32000}]),
        secret_key="ws-test",
    )
    yield created
    LLMProviderRepository.delete(created)


def _communicator(user, session_id: str) -> WebsocketCommunicator:
    """构造带已认证 scope 的 communicator。

    真实部署里 scope 由 `JWTAuthMiddleware` 填充；这里直接写入等价字段，
    避免测试里去伪造 JWT。
    """
    from Tenon.asgi import application

    return WebsocketCommunicator(
        application,
        f"/ws/agent/chat/{session_id}",
        headers=[],
    )


def _scoped_user(user, session_id) -> dict:
    """模拟 JWT 中间件写入的 scope 字段。

    注意 `url_route` 必须手动注入：`WebsocketCommunicator` 直接接收 consumer
    类（而非 ASGI 应用）时不会解析路径参数。走真实 `application` 时由
    Django 的 URLRouter 填充。
    """
    return {
        "user_id": int(user.pk),
        "username": user.userName,
        "url_route": {"kwargs": {"session_id": str(session_id)}},
    }


import pytest_asyncio  # noqa: E402 - 放在文件末尾避免影响非 async 用例


@pytest_asyncio.fixture
async def ws_session(chat_user, provider):
    """建一个属于 chat_user 的会话。"""
    session = await sync_to_async(repo.create_session)(chat_user, title="WS 测试会话")
    await sync_to_async(repo.update_session)(
        chat_user,
        session.pk,
        expected_version=session.version,
        provider_key="ws-test",
        model_name="mock-chat",
    )
    return await sync_to_async(repo.get_session)(chat_user, session.pk)


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_websocket_rejects_session_of_another_user(chat_user, provider):
    """别人的会话不能连——关闭码 4003，且不泄露会话存在性。"""
    from src.apps.agent.consumer import AgentChatConsumer

    other = await sync_to_async(User.objects.create)(
        userName="agent_ws_other", password="x", passwordSalt="salt-ws-other",
    )
    session = await sync_to_async(repo.create_session)(other, title="他人的会话")

    communicator = WebsocketCommunicator(
        AgentChatConsumer.as_asgi(),
        f"/ws/agent/chat/{session.pk}",
    )
    communicator.scope.update(_scoped_user(chat_user, session.pk))

    connected, code = await communicator.connect()
    assert connected is False
    assert code == 4003
    await communicator.disconnect()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_websocket_streams_answer_and_persists_messages(ws_session, chat_user):
    """发一条消息能收到增量与完成事件，并且两侧消息都落库。"""
    from src.apps.agent.consumer import AgentChatConsumer

    communicator = WebsocketCommunicator(
        AgentChatConsumer.as_asgi(),
        f"/ws/agent/chat/{ws_session.pk}",
    )
    communicator.scope.update(_scoped_user(chat_user, ws_session.pk))

    connected, _ = await communicator.connect()
    assert connected is True

    ready = await communicator.receive_json_from(timeout=10)
    assert ready["data"]["type"] == "session.ready"

    await communicator.send_json_to({
        "action": "agent:command",
        "data": {"type": "chat.send", "content": "你好"},
    })

    deltas: list[str] = []
    completed = False
    for _ in range(60):
        message = await communicator.receive_json_from(timeout=20)
        event = message.get("data") or {}
        if event.get("type") == "assistant.delta":
            deltas.append(str(event["payload"].get("delta") or ""))
        elif event.get("type") == "run.completed":
            completed = True
            break
        elif event.get("type") == "run.failed":
            pytest.fail(f"运行失败: {event['payload']}")

    assert completed, "未收到 run.completed"
    assert "".join(deltas) == "流式的回答"

    rows = await sync_to_async(
        lambda: list(AgentMessage.objects.filter(session_id=ws_session.pk).order_by("seq"))
    )()
    roles = [row.role for row in rows]
    assert roles == ["user", "assistant"]
    assert rows[1].content_redacted == "流式的回答"

    # 断线重连（带已处理水位）必须补发缺失的事件：没有这一步，重连后
    # "运行结束"永远到不了前端，会话会一直显示"处理中"。
    reconnect = WebsocketCommunicator(
        AgentChatConsumer.as_asgi(),
        f"/ws/agent/chat/{ws_session.pk}?last_seq=1",
    )
    reconnect.scope.update(_scoped_user(chat_user, ws_session.pk))
    connected, _ = await reconnect.connect()
    assert connected is True
    ready = await reconnect.receive_json_from(timeout=10)
    assert ready["data"]["type"] == "session.ready"

    replayed_types: list[str] = []
    for _ in range(20):
        message = await reconnect.receive_json_from(timeout=10)
        event = message.get("data") or {}
        replayed_types.append(str(event.get("type") or ""))
        if event.get("type") == "run.completed":
            # 重放的载荷带 seq：前端按 (会话, seq) 去重依赖它。
            assert int((event.get("payload") or {}).get("seq") or 0) > 1
            break
    # last_seq=1 表示 seq=1（run.started）已处理，只应补发之后的终态。
    assert replayed_types == ["run.completed"], f"重放内容不对: {replayed_types}"
    await reconnect.disconnect()

    await communicator.disconnect()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_empty_message_is_rejected(ws_session, chat_user):
    """空消息要明确报错，不能静默丢弃。"""
    from src.apps.agent.consumer import AgentChatConsumer

    communicator = WebsocketCommunicator(
        AgentChatConsumer.as_asgi(),
        f"/ws/agent/chat/{ws_session.pk}",
    )
    communicator.scope.update(_scoped_user(chat_user, ws_session.pk))
    await communicator.connect()
    await communicator.receive_json_from(timeout=10)

    await communicator.send_json_to({
        "action": "agent:command",
        "data": {"type": "chat.send", "content": "   "},
    })
    event = await communicator.receive_json_from(timeout=10)

    assert event["data"]["type"] == "error"
    assert event["data"]["payload"]["code"] == "EMPTY_CONTENT"
    await communicator.disconnect()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_unknown_command_reports_instead_of_silent_drop(ws_session, chat_user):
    """未知命令必须回报，静默丢弃会让前端一直等。"""
    from src.apps.agent.consumer import AgentChatConsumer

    communicator = WebsocketCommunicator(
        AgentChatConsumer.as_asgi(),
        f"/ws/agent/chat/{ws_session.pk}",
    )
    communicator.scope.update(_scoped_user(chat_user, ws_session.pk))
    await communicator.connect()
    await communicator.receive_json_from(timeout=10)

    await communicator.send_json_to({
        "action": "agent:command",
        "data": {"type": "not.a.real.command"},
    })
    event = await communicator.receive_json_from(timeout=10)

    assert event["data"]["type"] == "error"
    assert event["data"]["payload"]["code"] == "UNKNOWN_COMMAND"
    await communicator.disconnect()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_ping_returns_pong(ws_session, chat_user):
    """心跳可用，用于前端保活探测。"""
    from src.apps.agent.consumer import AgentChatConsumer

    communicator = WebsocketCommunicator(
        AgentChatConsumer.as_asgi(),
        f"/ws/agent/chat/{ws_session.pk}",
    )
    communicator.scope.update(_scoped_user(chat_user, ws_session.pk))
    await communicator.connect()
    await communicator.receive_json_from(timeout=10)

    await communicator.send_json_to({"action": "ping"})
    event = await communicator.receive_json_from(timeout=10)

    assert event["data"]["type"] == "pong"
    await communicator.disconnect()
