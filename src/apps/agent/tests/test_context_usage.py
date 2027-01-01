"""上下文指标只来源于模型实际用量。"""
import pytest
from pydantic_ai.messages import ModelResponse, TextPart
from pydantic_ai.usage import RequestUsage

from src.apps.agent.models import AgentRun, AgentSession
from src.apps.agent.services.context_usage import latest_context, snapshot_from_messages
from src.apps.core.llm.models import LLMProvider
from src.apps.core.llm.providers import LLMProviderRepository, validate_models
from src.apps.user_manager.models import User


def test_context_snapshot_uses_last_request_and_weighted_cache() -> None:
    """上下文不累加多轮输入，缓存按输入 token 加权。"""
    messages=[
        ModelResponse(parts=[TextPart("first")],usage=RequestUsage(input_tokens=100,output_tokens=10,cache_read_tokens=50)),
        ModelResponse(parts=[TextPart("last")],usage=RequestUsage(input_tokens=200,output_tokens=20,cache_read_tokens=200)),
    ]
    snapshot=snapshot_from_messages(messages,window_tokens=1000,model_name="model")
    assert snapshot is not None
    payload=snapshot.payload()
    assert payload["current_tokens"] == 220
    assert payload["usage_ratio"] == .22
    assert payload["cache_hit_ratio"] == 250/300
    assert "breakdown" not in payload


def test_unspecified_capacity_preserves_observed_tokens():
    snapshot = snapshot_from_messages(
        [ModelResponse(parts=[], usage=RequestUsage(input_tokens=81000, output_tokens=1000))],
        window_tokens=0, model_name="local",
    )
    assert snapshot.payload() == {"current_tokens": 82000, "model_name": "local", "cache_hit_ratio": 0}


def test_context_snapshot_does_not_invent_missing_usage() -> None:
    """上游没有输入计数时不展示伪造的占用百分比。"""
    assert snapshot_from_messages([ModelResponse(parts=[])],window_tokens=1000,model_name="model") is None


@pytest.fixture
def ctx_user(db):
    """一个最小可用用户，用于会话上下文恢复测试。"""
    return User.objects.create(
        userName="agent_ctx_user", password="x", passwordSalt="salt-ctx",
    )


@pytest.mark.django_db
def test_latest_context_follows_updated_provider_window(ctx_user) -> None:
    """供应商配置更新后，恢复的快照必须展示当前窗口而不是冻结的旧值。

    真实事故场景：运行时目录未声明窗口，快照落的是 32000 兜底值；用户随后
    把模型窗口配成 100 万，重开会话指示器仍显示 `7.4万/3.2万 (100.0%)`。
    占用是历史事实保持原值，窗口与比例按当前配置重算。
    """
    LLMProvider.objects.filter(provider_key="ctx-test-provider").delete()
    provider = LLMProviderRepository.create(
        provider_key="ctx-test-provider",
        display_name="上下文测试供应商",
        connector_id="openai-compatible",
        base_url="http://127.0.0.1:19999",
        is_default=False,
        enabled=True,
        models=validate_models([{"name": "ctx-chat", "context_window": 1_000_000}]),
        secret_key="ctx-test-provider",
    )
    session = AgentSession.objects.create(
        user=ctx_user, provider_key="ctx-test-provider", model_name="ctx-chat",
    )
    AgentRun.objects.create(
        session=session,
        token_usage={"context": {
            "current_tokens": 74_174, "window_tokens": 32_000,
            "usage_ratio": 2.317_9, "cache_hit_ratio": 0.99, "model_name": "ctx-chat",
        }},
    )

    restored = latest_context(ctx_user.id, str(session.pk))
    assert restored is not None
    # 占用是历史事实，不被新配置改写。
    assert restored["current_tokens"] == 74_174
    assert restored["window_tokens"] == 1_000_000
    assert restored["usage_ratio"] == pytest.approx(74_174 / 1_000_000)
    assert restored["cache_hit_ratio"] == 0.99
    provider.delete()


@pytest.mark.django_db
def test_latest_context_keeps_snapshot_when_provider_unresolvable(ctx_user) -> None:
    """供应商被删除时不伪造窗口：保留快照原值。"""
    session = AgentSession.objects.create(
        user=ctx_user, provider_key="ctx-gone-provider", model_name="ctx-gone",
    )
    AgentRun.objects.create(
        session=session,
        token_usage={"context": {
            "current_tokens": 500, "window_tokens": 4_096,
            "usage_ratio": 0.1221, "cache_hit_ratio": 0.0, "model_name": "ctx-gone",
        }},
    )

    restored = latest_context(ctx_user.id, str(session.pk))
    assert restored is not None
    assert restored["window_tokens"] == 4_096
    assert restored["usage_ratio"] == 0.1221


@pytest.mark.django_db
def test_latest_context_keeps_snapshot_when_window_already_matches(ctx_user) -> None:
    """目录已声明且与快照一致时原样返回，不引入多余改写。"""
    LLMProvider.objects.filter(provider_key="ctx-same-provider").delete()
    provider = LLMProviderRepository.create(
        provider_key="ctx-same-provider",
        display_name="一致供应商",
        connector_id="openai-compatible",
        base_url="http://127.0.0.1:19997",
        is_default=False,
        enabled=True,
        models=validate_models([{"name": "ctx-same", "context_window": 64_000}]),
        secret_key="ctx-same-provider",
    )
    session = AgentSession.objects.create(
        user=ctx_user, provider_key="ctx-same-provider", model_name="ctx-same",
    )
    AgentRun.objects.create(
        session=session,
        token_usage={"context": {
            "current_tokens": 32_000, "window_tokens": 64_000,
            "usage_ratio": 0.5, "cache_hit_ratio": 0.1, "model_name": "ctx-same",
        }},
    )

    restored = latest_context(ctx_user.id, str(session.pk))
    assert restored is not None
    assert restored == {
        "current_tokens": 32_000, "window_tokens": 64_000,
        "usage_ratio": 0.5, "cache_hit_ratio": 0.1, "model_name": "ctx-same",
    }
    provider.delete()

