"""前缀缓存的接线测试。

提示词侧稳定（`test_prompt_cache.py`）只解决了一半问题：请求里还得真的
带上缓存开关。本文件验证从网关到适配器的这条连线——此前它**是断的**：
三个适配器完全忽略 `options`，于是 `cache=True` 从来没到模型手上。
"""
from __future__ import annotations

import pytest

from src.apps.core.llm.adapters import _shared_model_settings


def test_cache_flag_is_forwarded():
    """`cache` 必须被转发——这是整条链的关键开关。"""
    settings = _shared_model_settings({"cache": True})

    assert settings == {"cache": True}


def test_unknown_options_are_dropped():
    """未知键被忽略而不是抛错：网关可能带业务侧自定义字段。"""
    settings = _shared_model_settings({"cache": True, "our_internal_flag": "x"})

    assert settings == {"cache": True}


def test_none_values_are_skipped():
    """显式 None 不覆盖模型默认值。"""
    settings = _shared_model_settings({"cache": None, "temperature": 0.2})

    assert settings == {"temperature": 0.2}


def test_non_mapping_options_returns_empty():
    """非映射入参退化为空，不抛错。"""
    assert _shared_model_settings(None) == {}


def test_common_sampling_settings_forwarded():
    """常用采样参数也在白名单内。"""
    settings = _shared_model_settings({
        "temperature": 0.3,
        "max_tokens": 1024,
        "top_p": 0.9,
        "stop_sequences": ["</s>"],
    })

    assert settings == {
        "temperature": 0.3,
        "max_tokens": 1024,
        "top_p": 0.9,
        "stop_sequences": ["</s>"],
    }


def test_anthropic_adapter_passes_cache_setting(monkeypatch):
    """Anthropic 适配器把 cache 设置交给 AnthropicModel。

    Anthropic 的 prompt cache 需要 `cache_control` 断点；`cache=True` 让
    pydantic_ai 自己在稳定前缀处放置断点。若这里没传进去，缓存永不生效。
    """
    from src.apps.core.llm import adapters

    captured: dict = {}

    class _FakeAnthropicModel:
        """捕获构造参数的 AnthropicModel 桩。"""

        def __init__(self, *, model_name, provider, settings=None):
            """记录模型名与设置。"""
            captured["model_name"] = model_name
            captured["settings"] = settings

    import pydantic_ai.models.anthropic as anthropic_module
    import pydantic_ai.providers.anthropic as anthropic_provider

    monkeypatch.setattr(anthropic_module, "AnthropicModel", _FakeAnthropicModel)
    monkeypatch.setattr(
        anthropic_provider, "AnthropicProvider",
        lambda **kwargs: object(),
    )

    adapter = adapters.AnthropicCompatibleAdapter()
    adapter.build_model(adapters.AdapterRequest(
        connector_id="anthropic-compatible",
        base_url="https://api.example.com",
        api_key="sk-test",
        model_name="claude-x",
        options={"cache": True},
    ))

    assert captured["settings"] == {"cache": True}


def test_openai_responses_adapter_passes_cache_setting(monkeypatch):
    """Responses 适配器同样把 cache 设置交给模型。"""
    from src.apps.core.llm import adapters

    captured: dict = {}

    class _FakeResponsesModel:
        """捕获构造参数的 OpenAIResponsesModel 桩。"""

        def __init__(self, *, model_name, provider, settings=None):
            """记录传入的设置。"""
            captured["settings"] = settings

    import pydantic_ai.models.openai as openai_module
    import pydantic_ai.providers.openai as openai_provider

    monkeypatch.setattr(openai_module, "OpenAIResponsesModel", _FakeResponsesModel)
    monkeypatch.setattr(
        openai_provider, "OpenAIProvider", lambda **kwargs: object(),
    )

    adapter = adapters.OpenAIResponsesAdapter()
    adapter.build_model(adapters.AdapterRequest(
        connector_id="openai-responses",
        base_url="https://api.example.com",
        api_key="sk-test",
        model_name="gpt-x",
        options={"cache": True},
    ))

    assert captured["settings"]["cache"] is True


def test_openai_chat_adapter_keeps_reasoning_and_cache(monkeypatch):
    """Chat 适配器同时保留推理参数与缓存开关。

    推理参数走 `extra_body`，缓存开关走顶层 `cache`——两者不能互相覆盖。
    """
    from src.apps.core.llm import adapters

    captured: dict = {}

    class _FakeChatModel:
        """捕获构造参数的 CompatibleChatModel 桩。"""

        def __init__(self, *, model_name, provider, settings=None):
            """记录传入的设置。"""
            captured["settings"] = settings

    from src.apps.core.llm import chat_model
    import pydantic_ai.providers.openai as openai_provider

    monkeypatch.setattr(chat_model, "CompatibleChatModel", _FakeChatModel)
    monkeypatch.setattr(
        openai_provider, "OpenAIProvider", lambda **kwargs: object(),
    )

    adapter = adapters.OpenAICompatibleAdapter()
    adapter.build_model(adapters.AdapterRequest(
        connector_id="openai-compatible",
        base_url="https://api.example.com",
        api_key="sk-test",
        model_name="o3-mini",
        options={"cache": True, "thinking_mode": "high"},
    ))

    assert captured["settings"]["cache"] is True
    assert "extra_body" in captured["settings"]


def _stub_provider(monkeypatch, *, prompt_cache: str | None = None):
    """stub 供应商解析与查询，返回收到的 model_settings。

    Args:
        monkeypatch: pytest fixture。
        prompt_cache: 供应商 limits 里的 prompt_cache 配置；None 表示不配置（默认 on）。

    Returns:
        收集调用参数的容器，键 `settings`。
    """
    from src.apps.agent import llm as agent_llm
    from src.apps.core.llm import gateway

    seen: dict = {}

    def fake_build_model(provider_key, model_name, *, purpose="chat", model_settings=None):
        """记录网关收到的 model_settings。"""
        seen["settings"] = dict(model_settings or {})

        class _Built:
            """携带桩模型对象的构建结果。"""

            model = object()

        return _Built()

    class _Resolved:
        """供应商解析结果的桩对象。"""

        provider_key = "p"
        model_name = "m"
        context_window = 1000
        model_entry: dict = {}

    class _ProviderRow:
        """供应商配置行的桩对象，limits 按参数构造。"""

        limits = {} if prompt_cache is None else {"prompt_cache": prompt_cache}

    monkeypatch.setattr(gateway, "build_model", fake_build_model)
    monkeypatch.setattr(gateway, "resolve_provider", lambda p, m: _Resolved())
    monkeypatch.setattr(
        "src.apps.core.llm.providers.LLMProviderRepository.get",
        lambda key: _ProviderRow(),
    )
    return seen


def test_agent_llm_enables_cache_by_default(monkeypatch):
    """Agent 侧解析模型时默认带 cache=True。"""
    seen = _stub_provider(monkeypatch)

    from src.apps.agent import llm as agent_llm

    agent_llm.resolve_model("p", "m")

    assert seen["settings"]["cache"] is True


def test_agent_llm_allows_cache_opt_out(monkeypatch):
    """调用方可显式关闭缓存（如需要确定性对比实验）。"""
    seen = _stub_provider(monkeypatch)

    from src.apps.agent import llm as agent_llm

    agent_llm.resolve_model("p", "m", options={"cache": False})

    assert seen["settings"]["cache"] is False


def test_provider_can_disable_cache(monkeypatch):
    """供应商配置 prompt_cache=off 时默认关闭——部分网关不认顶层 cache 语义。"""
    seen = _stub_provider(monkeypatch, prompt_cache="off")

    from src.apps.agent import llm as agent_llm

    agent_llm.resolve_model("p", "m")

    assert seen["settings"]["cache"] is False
