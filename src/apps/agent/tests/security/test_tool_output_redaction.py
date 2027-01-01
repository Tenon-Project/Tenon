"""模型工具、实时事件和内联历史使用同一脱敏边界。"""
from __future__ import annotations

from collections.abc import Mapping
from types import SimpleNamespace

import pytest

from src.apps.agent.agents import AgentProfile, _make_tool_function
from src.apps.agent.security.sanitizer import REDACTED
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
from src.apps.user_manager.models import User


@pytest.fixture
def actor(transactional_db) -> User:
    """工具执行主体：宿主统一资源门禁要求真实且未禁用的用户行。"""
    return User.objects.create(userName="redaction-test", password="x", passwordSalt="x")


@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_actual_tool_callable_redacts_model_events_and_history(fails: bool, actor: User) -> None:
    """执行和失败均使用真实工具包装器，原参数仅交给执行函数。"""
    events: list[Mapping[str, object]] = []
    received: list[Mapping[str, object]] = []

    async def sink(kind: str, payload: Mapping[str, object]) -> None:
        """捕获实际实时出口。"""
        events.append(payload)

    def execute(arguments: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
        """执行函数收到原参数，输出前统一处理凭据。"""
        received.append(arguments)
        if fails:
            raise ValueError("工具拒绝修改受保护字段")
        return {"content": '{"nested":{"token":"synthetic-result-secret"}}'}

    profile = AgentProfile.of(
        username=actor.userName,
        user=actor,
        user_id=actor.pk,
        mode="plan",
        event_sink=sink,
    )
    spec = ToolSpec(name="redaction-test", description="脱敏测试", parameters_schema={"type": "object"}, risk_level=RiskLevel.READ, handler=execute)
    result = await _make_tool_function(spec)(SimpleNamespace(deps=profile, tool_call_id="redaction-call"), path="message.email_password", value="synthetic-input-secret")
    history = profile.drain_tool_calls()
    assert received[0]["value"] == "synthetic-input-secret"
    for payload in (result, events, history):
        assert "synthetic-input-secret" not in str(payload)
        assert "synthetic-result-secret" not in str(payload)
    assert events[0]["args"]["value"] == REDACTED
    assert history[0]["args"]["value"] == REDACTED
    assert len(events) == 2


def test_token_usage_counters_are_distinct_from_credentials() -> None:
    """数值计量可以进入模型，凭据及伪装成计量的字符串仍脱敏。"""
    from src.apps.agent.security.sanitizer import sanitize_payload

    result = sanitize_payload({"consumed": {"tokens": 200}, "input_tokens": 100, "token": 123456, "access_token": "synthetic", "budget_tokens": "credential-like"})
    assert result["consumed"]["tokens"] == 200
    assert result["input_tokens"] == 100
    assert result["token"] == REDACTED
    assert result["access_token"] == REDACTED
    assert result["budget_tokens"] == REDACTED


def test_auth_prefix_fields_are_not_over_redacted() -> None:
    """auth 凭据键命中，author/authority 等同前缀普通字段不误伤。"""
    from src.apps.agent.security.sanitizer import sanitize_payload

    result = sanitize_payload({"author": "feng", "authority": "root", "authorize_url": "https://example.invalid/oauth", "auth_token": "synthetic", "basic_auth": "synthetic"})
    assert result["author"] == "feng"
    assert result["authority"] == "root"
    assert result["authorize_url"] == "https://example.invalid/oauth"
    assert result["auth_token"] == REDACTED
    assert result["basic_auth"] == REDACTED


@pytest.mark.parametrize("scheme", ["Bearer", "Basic", "bEaReR"])
def test_authorization_header_redacts_the_whole_credential(scheme):
    from src.apps.agent.security.sanitizer import sanitize_text

    text = f"Authorization: {scheme} private-value==\nserver: healthy"
    assert sanitize_text(text) == "Authorization=***\nserver: healthy"
