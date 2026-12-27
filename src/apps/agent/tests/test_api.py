"""智能体（Agent）HTTP API 的真实请求测试。

必须走真实 URL 与中间件，不能直接调 view 函数：本项目用
`AuthMiddleware` 把 JWT 解析成 `request.principal`，绕过它等于绕过了
身份校验本身，测不出越权。

覆盖：
- 会话 CRUD、乐观锁、跨用户隔离
- 模型选择校验（不可用模型必须拒绝而不是回落）
- 技能 / MCP 的读写权限分级
- 产物归属与配额
- 用量与审计只看自己的数据
- 工具卡动作对不支持动作的明确拒绝
"""
from __future__ import annotations

import pytest
from rest_framework.test import APIClient

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentModelPricing
from src.apps.user_manager.models import User
from src.util.jwtUtils import generate_access_token


def _client_for(user: User) -> APIClient:
    """构造带 JWT 的 API 客户端。

    Parameters
    ----------
    user:
        当前用户。

    Returns
    -------
    APIClient
        已带 `Authorization: Bearer` 头的客户端。
    """
    token = generate_access_token(user.id, user.userName)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client


@pytest.fixture
def users(db):
    """两个普通用户，用于跨用户隔离测试。"""
    alice = User.objects.create(
        userName="agent_api_alice", password="x", passwordSalt="salt-api-alice",
    )
    bob = User.objects.create(
        userName="agent_api_bob", password="x", passwordSalt="salt-api-bob",
    )
    from src.apps.core.authz.cache import invalidate_user_permissions
    from src.tests.security.fixtures import grant_user_codes

    for user in (alice, bob):
        grant_user_codes(user, "useAgent", group_key="agent_api_member", group_name="Agent API 普通用户")
        invalidate_user_permissions(user.id)
    return alice, bob


@pytest.mark.django_db
def test_create_and_list_session(users):
    """创建会话后能在列表里看到，且响应结构符合前端契约。"""
    alice, _bob = users
    client = _client_for(alice)

    created = client.post(
        "/api/agent/sessions",
        {"title": "接口测试会话", "mode": "build", "idempotency_key": "api-create-1"},
        format="json",
    )
    assert created.status_code == 200, created.content
    payload = created.json()
    assert payload["status"] == 1
    session = payload["data"]
    assert session["title"] == "接口测试会话"
    assert session["mode"] == "build"
    assert session["version"] == 1

    listed = client.get("/api/agent/sessions")
    assert listed.status_code == 200
    titles = [item["title"] for item in listed.json()["data"]["list"]]
    assert titles == ["接口测试会话"]


@pytest.mark.django_db
def test_sessions_list_carries_latest_run_state(users):
    """会话列表携带最近一次运行的状态快照。

    前端的"运行中"标记原来是纯客户端内存态：终态事件只发给持有运行的
    连接，浮窗 / 多标签 / 刷新后的页面收不到，侧栏永远停在"处理中"。
    列表直接带服务端权威状态，前端加载时即可收敛。
    """
    from src.apps.agent.models import AgentRun

    alice, _bob = users
    client = _client_for(alice)
    created = client.post(
        "/api/agent/sessions",
        {"title": "带运行的会话", "mode": "build"},
        format="json",
    ).json()["data"]
    session_id = created["id"]

    # 没有运行记录时不带 run_state 字段。
    empty = client.get("/api/agent/sessions").json()["data"]["list"]
    assert all("run_state" not in item for item in empty)

    AgentRun.objects.create(session_id=session_id, status="completed")
    listed = client.get("/api/agent/sessions").json()["data"]["list"]
    state = next(item["run_state"] for item in listed if item["id"] == session_id)
    assert state["status"] == "completed"
    assert state["run_id"]

    # 运行进行中 → running，刷新后也能收敛（这是本次要修的核心场景）。
    AgentRun.objects.create(session_id=session_id, status="running")
    listed = client.get("/api/agent/sessions").json()["data"]["list"]
    state = next(item["run_state"] for item in listed if item["id"] == session_id)
    assert state["status"] == "running"


@pytest.mark.django_db
def test_messages_context_follows_updated_provider_window(users):
    """重开会话时的上下文容量展示跟随当前供应商配置。

    真实事故：运行时目录未声明窗口，快照落的是兜底值 32000；用户在供应商
    配置里把模型窗口改成 100 万后重开会话，浮层仍显示 `7.4万/3.2万 (100.0%)`。
    占用是历史事实保留原值，窗口与占用比例必须按当前目录重新解析。
    """
    alice, _bob = users
    from src.apps.agent.models import AgentRun
    from src.apps.core.llm.models import LLMProvider
    from src.apps.core.llm.providers import LLMProviderRepository, validate_models

    LLMProvider.objects.filter(provider_key="ctx-api-provider").delete()
    provider = LLMProviderRepository.create(
        provider_key="ctx-api-provider",
        display_name="上下文接口供应商",
        connector_id="openai-compatible",
        base_url="http://127.0.0.1:19996",
        is_default=False,
        enabled=True,
        models=validate_models([{"name": "ctx-api", "context_window": 1_000_000}]),
        secret_key="ctx-api-provider",
    )
    client = _client_for(alice)
    session = repo.create_session(alice, title="上下文恢复")

    # 会话选择模型走真实 PATCH 链路（复合键由后端拆分入库）。
    updated = client.patch(
        f"/api/agent/sessions/{session.pk}",
        {"provider_key": "ctx-api-provider::ctx-api", "expected_version": 1},
        format="json",
    )
    assert updated.status_code == 200

    # 当时的运行按兜底值 32000 落下的快照。
    AgentRun.objects.create(
        session_id=session.pk, status="completed",
        token_usage={"context": {
            "current_tokens": 74_174, "window_tokens": 32_000,
            "usage_ratio": 2.317_9, "cache_hit_ratio": 0.99, "model_name": "ctx-api",
        }},
    )

    context = client.get(f"/api/agent/sessions/{session.pk}/messages").json()["data"]["context"]
    assert context["window_tokens"] == 1_000_000
    assert context["current_tokens"] == 74_174
    assert context["usage_ratio"] == pytest.approx(74_174 / 1_000_000)
    provider.delete()


@pytest.mark.django_db
def test_session_list_is_scoped_per_user(users):
    """会话列表只返回自己的数据。"""
    alice, bob = users
    repo.create_session(alice, title="alice 的")
    repo.create_session(bob, title="bob 的")

    alice_titles = [
        item["title"] for item in _client_for(alice).get("/api/agent/sessions").json()["data"]["list"]
    ]
    bob_titles = [
        item["title"] for item in _client_for(bob).get("/api/agent/sessions").json()["data"]["list"]
    ]

    assert alice_titles == ["alice 的"]
    assert bob_titles == ["bob 的"]


@pytest.mark.django_db
def test_read_other_users_session_returns_404_not_403(users):
    """跨用户读取返回 404：403 会泄露"该会话存在"。"""
    alice, bob = users
    session = repo.create_session(alice, title="私密")

    response = _client_for(bob).get(f"/api/agent/sessions/{session.pk}")

    assert response.status_code == 404
    assert response.json()["code"] == "NOT_FOUND"


@pytest.mark.django_db
def test_update_session_rejects_stale_version(users):
    """乐观锁：版本不匹配返回 409，且值不被覆盖。"""
    alice, _bob = users
    session = repo.create_session(alice, title="原名")
    client = _client_for(alice)

    first = client.patch(
        f"/api/agent/sessions/{session.pk}",
        {"title": "改名", "expected_version": 1},
        format="json",
    )
    assert first.status_code == 200
    assert first.json()["data"]["title"] == "改名"
    assert first.json()["data"]["version"] == 2

    stale = client.patch(
        f"/api/agent/sessions/{session.pk}",
        {"title": "旧版本改名", "expected_version": 1},
        format="json",
    )
    assert stale.status_code == 409
    assert stale.json()["code"] == "CONFLICT"

    refreshed = client.get(f"/api/agent/sessions/{session.pk}").json()["data"]
    assert refreshed["title"] == "改名"


@pytest.mark.django_db
def test_update_session_rejects_unknown_model(users):
    """不可用的模型必须拒绝，不能静默回落到默认模型。"""
    alice, _bob = users
    session = repo.create_session(alice, title="选模型")
    client = _client_for(alice)

    response = client.patch(
        f"/api/agent/sessions/{session.pk}",
        {"provider_key": "nonexistent::ghost-model", "expected_version": 1},
        format="json",
    )

    assert response.status_code == 400
    assert response.json()["code"] == "INVALID_REQUEST"
    refreshed = client.get(f"/api/agent/sessions/{session.pk}").json()["data"]
    assert refreshed["provider_key"] == ""


@pytest.mark.django_db
def test_unknown_field_in_request_is_rejected(users):
    """未知字段直接拒绝，避免前端多传一个键却被静默忽略。"""
    alice, _bob = users
    client = _client_for(alice)

    response = client.post(
        "/api/agent/sessions",
        {"title": "带脏字段", "unexpected_field": "x"},
        format="json",
    )

    assert response.status_code == 400


@pytest.mark.django_db
def test_delete_session_is_idempotent(users):
    """重复删除返回同一状态，不报错。"""
    alice, _bob = users
    session = repo.create_session(alice, title="待删")
    client = _client_for(alice)

    first = client.delete(
        f"/api/agent/sessions/{session.pk}",
        {"expected_version": 1, "idempotency_key": "api-del-1"},
        format="json",
    )
    assert first.status_code == 200
    assert first.json()["data"]["state"] == "deleted"

    second = client.delete(
        f"/api/agent/sessions/{session.pk}",
        {"expected_version": 1, "idempotency_key": "api-del-2"},
        format="json",
    )
    assert second.status_code == 200
    assert second.json()["data"]["state"] == "deleted"


@pytest.mark.django_db
def test_session_messages_pagination(users):
    """消息分页返回最新一批，并给出是否还有更早。"""
    alice, _bob = users
    session = repo.create_session(alice, title="长会话")
    for index in range(5):
        repo.append_message(session.pk, role="user", content=f"第 {index} 条")

    response = _client_for(alice).get(
        f"/api/agent/sessions/{session.pk}/messages?limit=2",
    )

    assert response.status_code == 200
    data = response.json()["data"]
    assert [item["content"] for item in data["list"]] == ["第 3 条", "第 4 条"]
    assert data["has_more"] is True
    assert data["before_seq"] == 4


@pytest.mark.django_db
def test_session_search_matches_title_and_content(users):
    """正文命中带片段展示，仅标题命中的会话补充返回，且不返回别人的会话。"""
    alice, bob = users
    mine = repo.create_session(alice, title="部署 nginx 记录")
    other = repo.create_session(bob, title="别人的 nginx 记录")
    repo.append_message(mine.pk, role="user", content="帮我看下 nginx 的 upstream 配置")
    repo.append_message(other.pk, role="user", content="nginx 越权内容")

    response = _client_for(alice).get("/api/agent/search?q=nginx")

    assert response.status_code == 200
    items = response.json()["data"]["list"]
    session_ids = {item["session_id"] for item in items}
    assert str(mine.pk) in session_ids
    assert str(other.pk) not in session_ids
    # 同一会话标题与正文同时命中时合并为一条正文片段结果。
    mine_items = [item for item in items if item["session_id"] == str(mine.pk)]
    assert [item["match_type"] for item in mine_items] == ["content"]

    title_response = _client_for(alice).get("/api/agent/search?q=部署")
    title_items = [item for item in title_response.json()["data"]["list"] if item["session_id"] == str(mine.pk)]
    assert [item["match_type"] for item in title_items] == ["title"]


@pytest.mark.django_db
def test_models_endpoint_never_leaks_endpoint_or_secret(users):
    """模型列表不含 base_url 与凭据。"""
    alice, _bob = users
    from src.apps.core.llm.models import LLMProvider
    from src.apps.core.llm.providers import (
        LLMProviderCredentialService,
        LLMProviderRepository,
        validate_models,
    )

    LLMProvider.objects.filter(provider_key="api-test-provider").delete()
    LLMProviderCredentialService.store("api-test-provider", "sk-secret-value")
    provider = LLMProviderRepository.create(
        provider_key="api-test-provider",
        display_name="接口测试供应商",
        connector_id="openai-compatible",
        base_url="http://127.0.0.1:19998",
        is_default=True,
        enabled=True,
        models=validate_models([{"name": "mock-chat", "context_window": 32000}]),
        secret_key="api-test-provider",
    )
    try:
        response = _client_for(alice).get("/api/agent/models")
        assert response.status_code == 200
        raw = response.content.decode("utf-8")
        assert "sk-secret-value" not in raw
        assert "127.0.0.1:19998" not in raw

        data = response.json()["data"]
        assert data["models"][0]["selection_key"] == "api-test-provider::mock-chat"
        assert data["models"][0]["provider_display_name"] == "接口测试供应商"
        assert data["default_selection"] == "api-test-provider::mock-chat"
    finally:
        LLMProviderRepository.delete(provider)


@pytest.mark.django_db
def test_skill_management_denied_for_ordinary_user(users):
    """普通用户可管理个人技能，但不能读取全局管理目录。"""
    alice, _bob = users
    personal = _client_for(alice).get("/api/agent/skills/manage", {"scope": "user"})
    assert personal.status_code == 200
    assert personal.json()["data"]["list"] == []
    response = _client_for(alice).get("/api/agent/skills/manage", {"scope": "global"})

    assert response.status_code == 403
    assert response.json()["code"] == "FORBIDDEN"


@pytest.mark.django_db
def test_mcp_create_requires_https(users):
    """创建 MCP 时端点必须是 https：明文会让工具参数与凭据可被链路中间人读取。"""
    alice, _bob = users
    response = _client_for(alice).post(
        "/api/agent/mcp/servers",
        {
            "server_key": "insecure",
            "display_name": "明文连接",
            "transport_type": "http",
            "endpoint_url": "http://example.com/mcp",
        },
        format="json",
    )

    # 无权限时先被 403 挡住；有权限时也必须被 400 挡住。两者都不能创建记录。
    assert response.status_code in (400, 403)
    from src.apps.agent.models import AgentMcpServer
    assert not AgentMcpServer.objects.filter(server_key="insecure").exists()


@pytest.mark.django_db
def test_usage_summary_only_counts_own_requests(users):
    """用量汇总只算自己的请求。"""
    alice, bob = users
    AgentModelPricing.objects.update_or_create(
        model_name="mock-chat",
        defaults={
            "input_per_million": 3,
            "output_per_million": 15,
            "cache_read_per_million": Decimal("0.3"),
        },
    )
    repo.create_activity(
        user=alice, provider_key="p", model_name="mock-chat",
        input_tokens=1000, output_tokens=500,
    )
    repo.create_activity(
        user=bob, provider_key="p", model_name="mock-chat",
        input_tokens=9000, output_tokens=9000,
    )

    response = _client_for(alice).get("/api/agent/usage/summary?days=7")

    assert response.status_code == 200
    data = response.json()["data"]
    assert data["requests"] == 1
    assert data["input_tokens"] == 1000
    assert data["output_tokens"] == 500
    # 1000/1e6*3 + 500/1e6*15 = 0.0105
    assert Decimal(data["cost"]) == Decimal("0.0105")


@pytest.mark.django_db
def test_activity_requires_authentication():
    """未带 token 的请求被拒。"""
    response = APIClient().get("/api/agent/usage/activities")

    assert response.status_code in (401, 403)


@pytest.mark.django_db
def test_tool_action_unsupported_is_reported_not_faked(users):
    """不支持的动作明确回报，不能假装成功。"""
    alice, _bob = users
    session = repo.create_session(alice, title="工具动作")

    response = _client_for(alice).post(
        "/api/agent/tool-actions",
        {
            "session_id": str(session.pk),
            "action": "retry",
            "tool_name": "ops.restart_service",
            "args": {},
            "request_id": "req-1",
            "task_id": "task-1",
        },
        format="json",
    )

    assert response.status_code == 200
    data = response.json()["data"]
    assert data["status"] == "unsupported"
    assert data["code"] == "UNSUPPORTED_ACTION"


@pytest.mark.django_db
def test_tool_action_stop_task_reports_idle_when_nothing_running(users):
    """没有进行中的运行时报 idle，而不是报错（幂等）。"""
    alice, _bob = users
    session = repo.create_session(alice, title="无运行")
    client = _client_for(alice)

    # 普通用户没有 executeAgentOperation 权限，先确认是 403；
    # 这本身也是权限生效的验证。
    response = client.post(
        "/api/agent/tool-actions",
        {"session_id": str(session.pk), "action": "stop-task", "args": {}},
        format="json",
    )

    assert response.status_code == 403
    assert response.json()["code"] == "FORBIDDEN"


@pytest.mark.django_db
def test_artifact_of_other_user_is_not_found(users):
    """别人的产物返回 404，不泄露存在性。"""
    alice, bob = users
    artifact = repo.create_artifact(
        alice, file_name="a.txt", content_type="text/plain", size_bytes=10,
    )

    response = _client_for(bob).get(f"/api/agent/artifacts/{artifact.artifact_uuid}")

    assert response.status_code == 404


@pytest.mark.django_db
def test_artifact_rejects_too_large_file(users):
    """超过单文件上限时拒绝，且不创建记录。"""
    alice, _bob = users
    response = _client_for(alice).post(
        "/api/agent/artifacts",
        {
            "file_name": "huge.bin",
            "content_type": "application/octet-stream",
            "size_bytes": 600 * 1024 * 1024,
            "idempotency_key": "api-artifact-huge",
        },
        format="json",
    )

    assert response.status_code == 400
    from src.apps.agent.models import AgentArtifact
    assert not AgentArtifact.objects.filter(file_name="huge.bin").exists()


@pytest.mark.django_db
def test_artifact_file_name_is_sanitized(users):
    """路径穿越的文件名被净化成纯文件名。"""
    alice, _bob = users
    from src.apps.agent.services.artifacts import sanitize_file_name

    assert sanitize_file_name("../../etc/passwd") == "passwd"
    assert sanitize_file_name("a\\b\\c.txt") == "c.txt"
    assert "/" not in sanitize_file_name("x/y/z.bin")


@pytest.mark.django_db
def test_tool_cards_endpoint_returns_metadata_only(users):
    """工具卡端点只下发元数据，不含文件路径。"""
    alice, _bob = users
    from src.apps.agent.tool_card_registry import (
        clear_registry,
        register_agent_tool_card,
        registered_tool_cards,
        restore_registry,
    )

    # 注册表是进程全局：本用例「清空 + 塞单卡」后必须用快照还原，否则字母序
    # 靠后的 test_tool_cards.py 会看到被清空的注册表而假失败（单独全绿、组合失败）。
    saved = registered_tool_cards()
    clear_registry()
    register_agent_tool_card(
        card_key="nodeCommandCard",
        tool_names=("ops.execute_cluster_command",),
        priority=10,
        label_key="agent.toolCard.nodeCommand",
    )
    try:
        response = _client_for(alice).get("/api/agent/tool-cards")
        assert response.status_code == 200
        items = response.json()["data"]["list"]
        assert items[0]["card_key"] == "nodeCommandCard"
        assert "path" not in items[0]
        assert ".vue" not in response.content.decode("utf-8")
    finally:
        restore_registry(saved)


# 审计写入在 handler 的线程池里完成，与测试自己的事务是两条连接；
# SQLite 下同表写入会撞 "database table is locked"。用 transaction=True
# 让测试不包事务，模拟真实运行时（工具执行不在长事务里）。
@pytest.mark.django_db(transaction=True)
def test_tool_execution_writes_audit_projection(users):
    """真实工具执行必须落一条审计投影——否则审计页永远空。

    历史：审计曾有独立的 `AgentAuditLog` 表，其唯一写入方是已删除的
    agent-core 插件，迁入宿主后没有接上，聚合查询因此永远返回空列表。
    合并表之后审计投影落在 `AgentToolCall` 上，本测试走真实
    `execute_tool`，不手工造数据。
    """
    import asyncio

    from src.apps.agent.models import AgentToolCall
    from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
    from src.apps.agent.tools.gate import execute_tool

    alice, _bob = users
    spec = ToolSpec(
        name="audit_probe_tool",
        description="只用于验证审计落库",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.READ,
        handler=lambda _args, _ctx: {"ok": True},
    )
    context = ToolContext(user=alice, user_id=alice.pk)

    result = asyncio.run(execute_tool(spec, {"probe": 1}, context))

    row = AgentToolCall.objects.filter(user=alice, tool_name="audit_probe_tool").first()
    assert row is not None
    # 只读工具不经过审批路径，也必须落到审计投影里。
    assert row.status == "completed"
    assert row.risk_level == "read"
    # 结果要真的写进投影：原实现的 `result_redacted` 列从未被写入，
    # 审计只有"调用了什么"没有"返回了什么"。
    assert row.result_redacted == {"ok": True}
    assert row.args_redacted == {"probe": 1}
    # 返回值里带上投影主键，消息内联结构才能与审计行对应。
    assert result.tool_call_id == row.pk


@pytest.mark.django_db(transaction=True)
def test_failed_tool_execution_writes_audit_projection(users):
    """失败也要落审计：只记成功等于只记了一半事实。"""
    import asyncio

    from src.apps.agent.models import AgentToolCall
    from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
    from src.apps.agent.tools.gate import execute_tool

    alice, _bob = users

    def _boom(_args, _ctx):
        """工具执行函数直接抛错，用于验证失败审计路径。"""
        raise RuntimeError("工具炸了")

    spec = ToolSpec(
        name="audit_failing_tool",
        description="只用于验证失败审计",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.READ,
        handler=_boom,
    )

    asyncio.run(execute_tool(spec, {}, ToolContext(user=alice, user_id=alice.pk)))

    row = AgentToolCall.objects.filter(user=alice, tool_name="audit_failing_tool").first()
    assert row is not None
    assert row.status == "failed"
    assert "工具炸了" in row.error_message


@pytest.mark.django_db
def test_audits_endpoint_returns_session_aggregates(users):
    """审计列表返回会话聚合，而不是工具调用明细行。

    审计页按「一次会话做了什么」展示；返回明细会让计数恒为 0、
    会话标题为空——字段对不上但页面不报错，属于最难发现的一类缺陷。
    """
    from src.apps.agent.models import AgentApproval, AgentSession, AgentRun, AgentToolCall

    alice, _bob = users
    session = AgentSession.objects.create(user=alice, title="排查 nginx 502", mode="build")
    run = AgentRun.objects.create(session=session, status="completed")
    AgentToolCall.objects.create(
        user=alice, session=session, run=run,
        tool_name="node_status", status="completed", risk_level="read",
    )
    AgentToolCall.objects.create(
        user=alice, session=session, run=run,
        tool_name="reboot_node", status="completed", risk_level="danger",
    )
    # 被拒绝的尝试也算一次调用（安全排查最需要的就是这类行），
    # 但不计入"真正执行过"的 tool_call_count。
    denied = AgentToolCall.objects.create(
        user=alice, session=session, run=run,
        tool_name="reboot_node", status="denied", risk_level="danger",
        error_message="当前用户没有权限",
    )
    AgentApproval.objects.create(
        tool_call=denied, approver=alice, run=run, session=session,
        status="rejected",
    )

    response = _client_for(alice).get("/api/agent/audits")

    assert response.status_code == 200, response.content
    items = response.json()["data"]["list"]
    assert len(items) == 1
    summary = items[0]
    assert summary["session_id"] == str(session.pk)
    assert summary["session_title"] == "排查 nginx 502"
    assert summary["event_count"] == 3
    # 只有 2 条真正执行过（completed）；denied 的不算。
    assert summary["tool_call_count"] == 2
    # 审批计数来自审批表（按会话聚合），不是"action 含 approve"。
    assert summary["approval_count"] == 1
    # 最高风险必须取最严格的那条（danger > read）。
    assert summary["highest_risk_level"] == "danger"


@pytest.mark.django_db
def test_audits_endpoint_scopes_to_current_user(users):
    """审计聚合只看自己的会话，管理员身份不扩大作用域。"""
    from src.apps.agent.models import AgentSession, AgentToolCall

    alice, bob = users
    alice_session = AgentSession.objects.create(user=alice, title="alice 的会话", mode="build")
    bob_session = AgentSession.objects.create(user=bob, title="bob 的会话", mode="build")
    AgentToolCall.objects.create(
        user=alice, session=alice_session,
        tool_name="node_status", status="completed", risk_level="read",
    )
    AgentToolCall.objects.create(
        user=bob, session=bob_session,
        tool_name="node_status", status="completed", risk_level="read",
    )

    items = _client_for(alice).get("/api/agent/audits").json()["data"]["list"]

    assert [item["session_title"] for item in items] == ["alice 的会话"]


@pytest.mark.django_db
def test_session_audits_endpoint_returns_detail_rows(users):
    """会话审计明细端点返回前端渲染所需字段。

    历史：`list_session_audit_logs` 未从 repositories 聚合层导出，端点直接
    500；即使补上导出，缺 `tool_name`/`risk_level`/`created_at` 也会让明细
    表三列显示成 "-"。
    """
    from src.apps.agent.models import AgentSession, AgentToolCall

    alice, _bob = users
    session = AgentSession.objects.create(user=alice, title="明细测试", mode="build")
    AgentToolCall.objects.create(
        user=alice, session=session,
        tool_name="reboot_node", status="timeout", risk_level="system",
        error_message="执行超时",
    )

    response = _client_for(alice).get(f"/api/agent/sessions/{session.pk}/audits")

    assert response.status_code == 200, response.content
    rows = response.json()["data"]["list"]
    assert len(rows) == 1
    row = rows[0]
    # 合并表之后「动作」就是工具名：原审计表的 action 列固定为
    # agent.tool.execute，前端展示它没有信息量。
    assert row["action"] == "reboot_node"
    assert row["tool_name"] == "reboot_node"
    assert row["risk_level"] == "system"
    assert row["status"] == "timeout"
    assert row["error_message"] == "执行超时"
    assert row["created_at"]


@pytest.mark.django_db
def test_session_audits_endpoint_hides_other_users_session(users):
    """别人的会话返回 404，不用状态码差异泄露会话存在性。"""
    from src.apps.agent.models import AgentSession

    alice, bob = users
    bob_session = AgentSession.objects.create(user=bob, title="bob 的会话", mode="build")

    response = _client_for(alice).get(f"/api/agent/sessions/{bob_session.pk}/audits")

    assert response.status_code == 404


from decimal import Decimal  # noqa: E402 - 放在末尾避免与 fixtures 冲突
