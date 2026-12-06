"""行内补全服务的单元测试。

覆盖提示词构造、输出清洗、失败降级、缓存与未知语言拒绝。模型调用本身用
桩替代，重点验证"任何失败都不抛异常"这一硬要求。
"""

from __future__ import annotations

from typing import Any

import pytest

from src.apps.core.llm import complete as completion


class _FakeAgent:
    """替代 pydantic-ai Agent，返回预设文本或抛出预设异常。"""

    def __init__(self, text: str = "", error: BaseException | None = None) -> None:
        self.text = text
        self.error = error
        self.prompts: list[str] = []
        self.model_settings: list[dict[str, Any]] = []

    def run_sync(self, prompt: str, model_settings: dict[str, Any] | None = None) -> Any:
        """记录调用参数并返回预设结果。"""
        self.prompts.append(prompt)
        if model_settings is not None:
            self.model_settings.append(model_settings)

        class _Result:
            output = self.text

        if self.error is not None:
            raise self.error
        return _Result()


@pytest.fixture(autouse=True)
def _isolate_dependencies(monkeypatch: pytest.MonkeyPatch) -> None:
    """把模型构造与缓存全部替换为进程内桩，避免真实 IO。"""
    monkeypatch.setattr(
        completion,
        "_build_model",
        lambda provider_key, model_name, thinking_mode="auto": object(),
    )

    store: dict[str, str] = {}

    class _Cache:
        def get(self, key: str) -> str | None:
            return store.get(key)

        def set(self, key: str, value: str, timeout: int) -> None:
            store[key] = value

    monkeypatch.setattr(completion, "cache", _Cache())


def _install_agent(monkeypatch: pytest.MonkeyPatch, agent: _FakeAgent) -> None:
    """把 Agent 工厂替换为返回给定桩。"""
    monkeypatch.setattr(completion, "_create_text_agent", lambda model, prompt: agent)


class TestBuildPrompt:
    def test_includes_language_hint_cursor_marker_and_context(self) -> None:
        prompt = completion.build_prompt(
            completion.CompletionRequest(language="shell", prefix="echo he", suffix="llo")
        )
        assert "POSIX shell 命令" in prompt
        assert "echo he" in prompt
        assert "<CURSOR>" in prompt
        assert "llo" in prompt

    def test_suffix_section_omitted_when_empty(self) -> None:
        prompt = completion.build_prompt(
            completion.CompletionRequest(language="json", prefix='{"a": 1}')
        )
        assert "光标之后" not in prompt

    def test_prefix_is_clipped_keeping_tail(self) -> None:
        prefix = "X" * 20000 + "TAIL"
        prompt = completion.build_prompt(
            completion.CompletionRequest(language="python", prefix=prefix)
        )
        assert "TAIL" in prompt
        # 超长部分被截断，提示词总量受限
        assert len(prompt) < completion.MAX_PREFIX_CHARS + 2000


class TestNormalizeCompletion:
    def test_strips_markdown_fence(self) -> None:
        assert completion._normalize_completion("```sh\nls -al\n```") == "ls -al"

    def test_strips_echoed_cursor_marker(self) -> None:
        assert completion._normalize_completion("echo hi<CURSOR>") == "echo hi"

    def test_strips_leading_chatter(self) -> None:
        assert completion._normalize_completion("补全：ls -al") == "ls -al"

    def test_blank_output_becomes_empty(self) -> None:
        assert completion._normalize_completion("   \n\n") == ""

    def test_preserves_leading_indentation(self) -> None:
        assert completion._normalize_completion("    print(x)") == "    print(x)"


class TestComplete:
    def test_returns_text_on_success(self, monkeypatch: pytest.MonkeyPatch) -> None:
        agent = _FakeAgent(text="ls -al")
        _install_agent(monkeypatch, agent)
        result = completion.complete(
            completion.CompletionRequest(language="shell", prefix="l")
        )
        assert result.ok is True
        assert result.text == "ls -al"
        assert result.latency_ms >= 0

    def test_passes_timeout_and_token_budget(self, monkeypatch: pytest.MonkeyPatch) -> None:
        agent = _FakeAgent(text="x")
        _install_agent(monkeypatch, agent)
        completion.complete(
            completion.CompletionRequest(language="shell", prefix="l"),
            timeout_ms=1500,
        )
        settings = agent.model_settings[0]
        assert settings["timeout"] == pytest.approx(1.5)
        assert settings["max_tokens"] == completion.MAX_COMPLETION_TOKENS

    def test_thinking_mode_forwarded_to_model_build(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """思考档位经模型构建参数透传给网关适配器翻译。"""
        agent = _FakeAgent(text="x")
        _install_agent(monkeypatch, agent)
        captured: dict[str, str] = {}

        def _fake_build(provider_key: str, model_name: str, thinking_mode: str = "auto") -> Any:
            captured["thinking_mode"] = thinking_mode
            return object()

        monkeypatch.setattr(completion, "_build_model", _fake_build)
        result = completion.complete(
            completion.CompletionRequest(language="shell", prefix="l"),
            thinking_mode="high",
        )
        assert result.ok is True
        assert captured["thinking_mode"] == "high"

    def test_thinking_mode_defaults_to_auto(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """不配置思考档位时不给适配器传 thinking_mode（走厂商默认）。"""
        agent = _FakeAgent(text="x")
        _install_agent(monkeypatch, agent)
        captured: dict[str, str] = {}

        def _fake_build(provider_key: str, model_name: str, thinking_mode: str = "auto") -> Any:
            captured["thinking_mode"] = thinking_mode
            return object()

        monkeypatch.setattr(completion, "_build_model", _fake_build)
        completion.complete(completion.CompletionRequest(language="shell", prefix="l"))
        assert captured["thinking_mode"] == "auto"

    def test_upstream_error_is_reported_not_raised(self, monkeypatch: pytest.MonkeyPatch) -> None:
        agent = _FakeAgent(error=RuntimeError("upstream 500"))
        _install_agent(monkeypatch, agent)
        result = completion.complete(
            completion.CompletionRequest(language="shell", prefix="l")
        )
        assert result.ok is False
        assert "upstream 500" in result.error

    def test_model_build_error_is_reported_not_raised(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _boom(provider_key: str, model_name: str, thinking_mode: str = "auto") -> Any:
            raise RuntimeError("没有可用的 LLM 连接器")

        monkeypatch.setattr(completion, "_build_model", _boom)
        result = completion.complete(
            completion.CompletionRequest(language="shell", prefix="l")
        )
        assert result.ok is False
        assert "连接器" in result.error

    def test_unsupported_language_rejected(self) -> None:
        result = completion.complete(
            completion.CompletionRequest(language="brainfuck", prefix="x")
        )
        assert result.ok is False
        assert "不支持的补全语言" in result.error

    def test_empty_prefix_rejected(self) -> None:
        result = completion.complete(
            completion.CompletionRequest(language="shell", prefix="   ")
        )
        assert result.ok is False
        assert "上下文" in result.error

    def test_second_identical_request_hits_cache(self, monkeypatch: pytest.MonkeyPatch) -> None:
        agent = _FakeAgent(text="ls")
        _install_agent(monkeypatch, agent)
        request = completion.CompletionRequest(language="shell", prefix="l", context_key="k")
        first = completion.complete(request)
        second = completion.complete(request)
        assert first.cached is False
        assert second.cached is True
        assert second.text == "ls"
        # 只调用了一次模型
        assert len(agent.prompts) == 1

    def test_cache_disabled_calls_model_each_time(self, monkeypatch: pytest.MonkeyPatch) -> None:
        agent = _FakeAgent(text="ls")
        _install_agent(monkeypatch, agent)
        request = completion.CompletionRequest(language="shell", prefix="l")
        completion.complete(request, use_cache=False)
        completion.complete(request, use_cache=False)
        assert len(agent.prompts) == 2

    def test_different_context_does_not_share_cache(self, monkeypatch: pytest.MonkeyPatch) -> None:
        agent = _FakeAgent(text="ls")
        _install_agent(monkeypatch, agent)
        completion.complete(completion.CompletionRequest(language="shell", prefix="l", context_key="a"))
        second = completion.complete(
            completion.CompletionRequest(language="shell", prefix="l", context_key="b")
        )
        assert second.cached is False

    def test_empty_model_output_is_still_ok(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """模型说不出有把握的补全时返回空串，前端据此不显示幽灵文本。"""
        agent = _FakeAgent(text="")
        _install_agent(monkeypatch, agent)
        result = completion.complete(
            completion.CompletionRequest(language="json", prefix='{"a"')
        )
        assert result.ok is True
        assert result.text == ""


class TestSanitizeError:
    def test_masks_api_keys(self) -> None:
        message = completion._sanitize_error(RuntimeError("bad key sk-abcdefghijklmnop"))
        assert "sk-abcdefghijklmnop" not in message
        assert "sk-***" in message

    def test_masks_bearer_tokens(self) -> None:
        message = completion._sanitize_error(RuntimeError("401 Bearer abc.def.ghi"))
        assert "abc.def.ghi" not in message

    def test_masks_url_credentials(self) -> None:
        message = completion._sanitize_error(RuntimeError("connect https://user:pass@host/x"))
        assert "user:pass" not in message

    def test_truncates_long_messages(self) -> None:
        message = completion._sanitize_error(RuntimeError("x" * 5000))
        assert len(message) <= 400
